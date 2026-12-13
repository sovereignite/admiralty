// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/sovereignite/admiralty"
	"github.com/sovereignite/galley"
	"github.com/sovereignite/signal/socket"
	pb "github.com/sovereignite/signal/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestRunNeedsItsSocket(t *testing.T) {
	if err := run(nil); !errors.Is(err, socket.ErrNotActivated) {
		t.Fatalf("run() = %v, want ErrNotActivated", err)
	}
}

func TestRunRejectsArguments(t *testing.T) {
	if err := run([]string{"extra"}); err == nil || errors.Is(err, socket.ErrNotActivated) {
		t.Fatalf("run(extra) = %v", err)
	}
}

func TestCreateDeviceCAReturnsTheMissingPolicy(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	server := admiralty.NewTrustServerForSetup(
		func(ctx context.Context, identity admiralty.DeviceIdentity) (*admiralty.Service, error) {
			return openService(ctx, identity, nil, directory)
		},
	)
	_, err := server.CreateDeviceCA(t.Context(), &pb.CreateDeviceCARequest{
		IpnsName: galley.CanonicalTestVectorIPNS,
		PeerId:   galley.CanonicalTestVectorPeerID,
	})
	if status.Code(err) != codes.PermissionDenied ||
		!strings.Contains(err.Error(), admiralty.ErrAuthorizationUnavailable.Error()) {
		t.Fatalf("CreateDeviceCA() = %v", err)
	}
}
