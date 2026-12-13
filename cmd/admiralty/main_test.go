// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package main

import (
	"context"
	"errors"
	"net"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/sovereignite/admiralty"
	"github.com/sovereignite/galley"
	"github.com/sovereignite/signal/socket"
	pb "github.com/sovereignite/signal/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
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

func createDeviceCA(ctx context.Context) error {
	server := admiralty.NewTrustServerForSetup(
		func(ctx context.Context, identity admiralty.DeviceIdentity) (*admiralty.Service, error) {
			return openService(ctx, identity, nil)
		},
	)
	_, err := server.CreateDeviceCA(ctx, &pb.CreateDeviceCARequest{
		IpnsName: galley.CanonicalTestVectorIPNS,
		PeerId:   galley.CanonicalTestVectorPeerID,
	})
	return err
}

func TestCreateDeviceCAReturnsTheMissingLifetime(t *testing.T) {
	ctx := peer.NewContext(t.Context(), &peer.Peer{Addr: &net.UnixAddr{Net: "unix"}})
	err := createDeviceCA(ctx)
	if status.Code(err) != codes.FailedPrecondition ||
		!strings.Contains(err.Error(), admiralty.ErrCertificateLifetimeUnset.Error()) {
		t.Fatalf("CreateDeviceCA() = %v", err)
	}
}

func TestCreateDeviceCADeniesACallerOffTheSocket(t *testing.T) {
	if err := createDeviceCA(t.Context()); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("CreateDeviceCA() = %v, want PermissionDenied", err)
	}
}

// SetupPolicy relies on the socket unit to keep everyone but root out.
func TestSocketUnitAdmitsOnlyRoot(t *testing.T) {
	unit, err := os.ReadFile("../../os/systemd/sovereignite-admiralty.socket")
	if err != nil {
		t.Fatal(err)
	}
	var listens, modes []string
	for line := range strings.Lines(string(unit)) {
		line = strings.TrimSpace(line)
		if value, ok := strings.CutPrefix(line, "ListenStream="); ok {
			listens = append(listens, value)
		}
		if value, ok := strings.CutPrefix(line, "SocketMode="); ok {
			modes = append(modes, value)
		}
		if strings.HasPrefix(line, "SocketUser=") || strings.HasPrefix(line, "SocketGroup=") {
			t.Errorf("the socket has another owner than root: %s", line)
		}
	}
	if !slices.Equal(listens, []string{socket.Path("admiralty")}) || !slices.Equal(modes, []string{"0600"}) {
		t.Fatalf("ListenStream = %v, SocketMode = %v", listens, modes)
	}
}
