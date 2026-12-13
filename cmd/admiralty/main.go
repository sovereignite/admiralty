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
				return openService(ctx, identity, armory.NewClient(keys))
			},
		))
	})
}

// openService keeps the trust state in memory. The policy authorizes the calls
// of the setup process only. The lifetimes of the two certificates, the public
// snapshot builder and the publisher are unset: every operation that needs one
// returns its error.
func openService(
	ctx context.Context,
	identity admiralty.DeviceIdentity,
	keys admiralty.CertificateKeyManager,
) (*admiralty.Service, error) {
	service, err := admiralty.NewService(admiralty.ServiceConfig{
		Identity:                   identity,
		Store:                      admiralty.NewMemoryStore(),
		KeyManager:                 keys,
		Policy:                     admiralty.SetupPolicy{},
		MaximumGrantLifetime:       10 * time.Minute,
		MaximumCertificateLifetime: 24 * time.Hour,
	})
	if err != nil {
		return nil, err
	}
	if err := service.Open(ctx); err != nil {
		return nil, err
	}
	return service, nil
}
