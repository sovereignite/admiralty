// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

// Command admiralty answers the sovereignite.v1.Trust calls on the socket
// systemd passes to it (sovereignite-admiralty.socket). It asks the Keys
// service for keys and certificates and never opens the TPM.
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
	"github.com/sovereignite/signal/socket"
	pb "github.com/sovereignite/signal/v1"
	"google.golang.org/grpc"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		slog.Error("trust service stopped", "error", err)
		os.Exit(1)
	}
}

func run(arguments []string) error {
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
	return socket.Serve(ctx, func(server *grpc.Server) {
		pb.RegisterTrustServer(server, admiralty.NewTrustServerForSetup(
			func(ctx context.Context, identity admiralty.DeviceIdentity) (*admiralty.Service, error) {
				return openService(ctx, identity, armory.NewClient(keys), lifetimes)
			},
		))
	})
}

// lifetimes are those of the device root CA, the issuing CA and the machine's
// own certificate. None is decided. Until all three are set, CreateDeviceCA
// returns an error that names the missing ones and asks armory for nothing:
// armory keeps the first certificate it signs for a CA.
var lifetimes admiralty.CertificateLifetimes

// openService keeps the trust state in memory. The policy authorizes the calls
// of the setup process only. The public snapshot builder and the publisher are
// unset: every operation that needs one returns its error.
func openService(
	ctx context.Context,
	identity admiralty.DeviceIdentity,
	keys admiralty.CertificateKeyManager,
	lifetimes admiralty.CertificateLifetimes,
) (*admiralty.Service, error) {
	service, err := admiralty.NewService(admiralty.ServiceConfig{
		Identity:                    identity,
		Store:                       admiralty.NewMemoryStore(),
		KeyManager:                  keys,
		Policy:                      admiralty.SetupPolicy{Lifetimes: lifetimes},
		MaximumGrantLifetime:        10 * time.Minute,
		MaximumCertificateLifetimes: lifetimes,
	})
	if err != nil {
		return nil, err
	}
	if err := service.Open(ctx); err != nil {
		return nil, err
	}
	return service, nil
}
