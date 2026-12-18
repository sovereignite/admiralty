// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

// Command admiralty answers the sovereignite.v1.Trust calls on the socket
// systemd passes to it (sovereignite-admiralty.socket). It asks the Keys service for
// keys, certificates and signatures and never opens the TPM.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sovereignite/admiralty"
	"github.com/sovereignite/armory"
	"github.com/sovereignite/signal/network"
	"github.com/sovereignite/signal/socket"
	pb "github.com/sovereignite/signal/v1"
	"google.golang.org/grpc"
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
		socket.Serve,
	)
}

// serve answers calls on the Unix socket until ctx ends. OpenPort opens the old
// network port, which answers no call. sign is armory's SignHandshake.
func serve(
	ctx context.Context,
	config admiralty.ServiceConfig,
	sign func(ctx context.Context, key, transcriptHash []byte) ([]byte, error),
	onSocket func(context.Context, func(*grpc.Server)) error,
) error {
	trust := admiralty.NewTrustServerForSetup(config)
	port, err := trust.NewPort(sign)
	if err != nil {
		return err
	}
	defer port.Close()
	return onSocket(ctx, func(server *grpc.Server) {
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
