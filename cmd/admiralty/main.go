// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

// Command admiralty answers the sovereignite.v1.Trust calls on the socket
// systemd passes to it (sovereignite-admiralty.socket). It asks the Keys service for
// keys, certificates and signatures and never opens the TPM. On the cluster's socket
// (sovereignite-admiralty-cluster.socket) it answers only Trust.GetOwner, over mutual
// TLS with the caller's mesh certificate.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/coreos/go-systemd/v22/activation"
	"github.com/sovereignite/admiralty"
	"github.com/sovereignite/armory"
	"github.com/sovereignite/signal/network"
	"github.com/sovereignite/signal/socket"
	pb "github.com/sovereignite/signal/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// recordPath is admiralty's own record. It matches StateDirectory= in
// sovereignite-admiralty.service, and no other service reads it.
const recordPath = "/var/lib/sovereignite/admiralty/trust.json"

func main() {
	if err := run(os.Args[1:], recordPath); err != nil {
		slog.Error("trust service stopped", "error", err)
		os.Exit(1)
	}
}

// run answers calls until the program is told to stop. It keeps the record in the
// file at path.
func run(arguments []string, path string) error {
	if len(arguments) != 0 {
		return fmt.Errorf("unexpected arguments: %v", arguments)
	}
	if err := lifetimes.Validate(); err != nil {
		return err
	}
	host, cluster, err := listeners()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	keys, err := socket.Dial("armory")
	if err != nil {
		return err
	}
	defer func() { _ = keys.Close() }()
	record, err := admiralty.NewFileStore(path)
	if err != nil {
		return err
	}
	return serve(
		ctx,
		configuration(record, armory.NewClient(keys), lifetimes),
		network.Sign(pb.NewKeysClient(keys)),
		host,
		cluster,
	)
}

// clusterSocket is the name of the cluster's socket (FileDescriptorName=).
const clusterSocket = "cluster"

// listeners returns the sockets that systemd passed: the host services' and, if it was
// passed, the cluster's.
func listeners() (host, cluster net.Listener, err error) {
	named, err := activation.ListenersWithNames()
	if err != nil {
		return nil, nil, fmt.Errorf("the sockets systemd passes: %w", err)
	}
	for name, sockets := range named {
		for _, listener := range sockets {
			if listener == nil {
				continue
			}
			target := &host
			if name == clusterSocket {
				target = &cluster
			}
			if *target != nil {
				return nil, nil, fmt.Errorf("systemd passed more than one socket for %q", name)
			}
			*target = listener
		}
	}
	if host == nil {
		return nil, nil, socket.ErrNotActivated
	}
	return host, cluster, nil
}

// serve answers calls on the host's Unix socket until ctx ends, and on the cluster's
// socket if there is one. OpenPort opens the old network port, which answers no call.
// sign is armory's SignHandshake.
func serve(
	ctx context.Context,
	config admiralty.ServiceConfig,
	sign func(ctx context.Context, key, transcriptHash []byte) ([]byte, error),
	host, cluster net.Listener,
) error {
	trust := admiralty.NewTrustServerForSetup(config)
	port, err := trust.NewPort(sign)
	if err != nil {
		return err
	}
	defer port.Close()
	// The cluster's IPFS node proves itself with mutual TLS. admiralty shows the
	// machine's certificate, and armory signs the handshake.
	if cluster != nil {
		clusterServer := grpc.NewServer(
			grpc.Creds(credentials.NewTLS(trust.ClusterTLS(sign))),
			grpc.ConnectionTimeout(admiralty.ClusterLimit),
		)
		pb.RegisterTrustServer(clusterServer, trust.NewClusterServer())
		go func() {
			if err := clusterServer.Serve(cluster); err != nil {
				slog.Error("admiralty stopped answering the cluster", "error", err)
			}
		}()
		defer clusterServer.Stop()
	} else {
		slog.Warn("systemd passed no cluster socket: the cluster's IPFS node does not reach admiralty")
	}
	return socket.ServeListener(ctx, host, func(server *grpc.Server) {
		pb.RegisterTrustServer(server, trust)
		pb.RegisterNetworkPortServer(server, port)
	})
}

// lifetimes are one year for the device root CA, 90 days for the two CAs below it,
// and 24 hours for the machine's own certificate and for that of the owner's device.
var lifetimes = admiralty.CertificateLifetimes{
	RootCA:       365 * 24 * time.Hour,
	IssuingCA:    90 * 24 * time.Hour,
	MeshCA:       90 * 24 * time.Hour,
	Device:       24 * time.Hour,
	DeviceClient: 24 * time.Hour,
}

// configuration is that of the trust service. The public snapshot builder and the
// publisher are unset: every operation that needs one returns its error.
func configuration(
	record admiralty.Store,
	keys admiralty.CertificateKeyManager,
	lifetimes admiralty.CertificateLifetimes,
) admiralty.ServiceConfig {
	return admiralty.ServiceConfig{
		Store:                       record,
		KeyManager:                  keys,
		Policy:                      admiralty.SetupPolicy{Lifetimes: lifetimes},
		MaximumGrantLifetime:        10 * time.Minute,
		MaximumCertificateLifetimes: lifetimes,
	}
}
