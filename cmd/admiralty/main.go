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
	"path/filepath"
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
	stateDirectory, err := os.MkdirTemp("", "sovereignite-trust-state-*")
	if err != nil {
		return fmt.Errorf("create trust state directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(stateDirectory) }()

	return socket.Serve(ctx, func(server *grpc.Server) {
		pb.RegisterTrustServer(server, admiralty.NewTrustServerForSetup(
			func(ctx context.Context, identity admiralty.DeviceIdentity) (*admiralty.Service, error) {
				return openService(ctx, identity, armory.NewClient(keys), stateDirectory)
			},
		))
	})
}

// openService leaves the authorization policy, the public snapshot builder and
// the publisher unset: every operation that needs one returns its error.
func openService(
	ctx context.Context,
	identity admiralty.DeviceIdentity,
	keys admiralty.CertificateKeyManager,
	stateDirectory string,
) (*admiralty.Service, error) {
	store, err := admiralty.NewFileStore(filepath.Join(stateDirectory, "state.json"))
	if err != nil {
		return nil, fmt.Errorf("open trust state: %w", err)
	}
	service, err := admiralty.NewService(admiralty.ServiceConfig{
		Identity:                   identity,
		Store:                      store,
		KeyManager:                 keys,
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
