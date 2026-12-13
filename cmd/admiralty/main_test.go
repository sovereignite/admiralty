// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sovereignite/admiralty"
	"github.com/sovereignite/armory"
	"github.com/sovereignite/galley"
	"github.com/sovereignite/signal/socket"
	pb "github.com/sovereignite/signal/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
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

func TestRunRefusesLifetimesInTheWrongOrder(t *testing.T) {
	decided := lifetimes
	defer func() { lifetimes = decided }()
	lifetimes = admiralty.CertificateLifetimes{RootCA: time.Hour, IssuingCA: 2 * time.Hour, Device: time.Minute}
	if err := run(nil); err == nil || errors.Is(err, socket.ErrNotActivated) {
		t.Fatalf("run() = %v", err)
	}
}

// untouchedKeys fails the test on any request to armory.
type untouchedKeys struct{ t *testing.T }

func (k untouchedKeys) Metadata(context.Context, armory.Role) (armory.KeyMetadata, error) {
	k.t.Error("armory was asked for a public key")
	return armory.KeyMetadata{}, errors.New("unexpected")
}

func (k untouchedKeys) IssueCertificate(context.Context, armory.CertificateRequest) ([]byte, error) {
	k.t.Error("armory was asked for a certificate")
	return nil, errors.New("unexpected")
}

func (k untouchedKeys) SignHandshake(context.Context, []byte) ([]byte, error) {
	k.t.Error("armory was asked for a signature")
	return nil, errors.New("unexpected")
}

func createDeviceCA(ctx context.Context, t *testing.T, lifetimes admiralty.CertificateLifetimes) error {
	t.Helper()
	server := admiralty.NewTrustServerForSetup(configuration(admiralty.NewMemoryStore(), untouchedKeys{t}, lifetimes))
	_, err := server.CreateDeviceCA(ctx, &pb.CreateDeviceCARequest{
		IpnsName: galley.CanonicalTestVectorIPNS,
		PeerId:   galley.CanonicalTestVectorPeerID,
	})
	return err
}

func without(remove func(*admiralty.CertificateLifetimes)) admiralty.CertificateLifetimes {
	changed := lifetimes
	remove(&changed)
	return changed
}

func TestCreateDeviceCANamesTheMissingLifetime(t *testing.T) {
	ctx := peer.NewContext(t.Context(), &peer.Peer{Addr: &net.UnixAddr{Net: "unix"}})
	for _, test := range []struct {
		lifetimes admiralty.CertificateLifetimes
		missing   string
	}{
		{admiralty.CertificateLifetimes{}, "device root CA, issuing CA, mesh CA, device certificate"},
		{without(func(l *admiralty.CertificateLifetimes) { l.RootCA = 0 }), "device root CA"},
		{without(func(l *admiralty.CertificateLifetimes) { l.IssuingCA = 0 }), "issuing CA"},
		{without(func(l *admiralty.CertificateLifetimes) { l.MeshCA = 0 }), "mesh CA"},
		{without(func(l *admiralty.CertificateLifetimes) { l.Device = 0 }), "device certificate"},
	} {
		err := createDeviceCA(ctx, t, test.lifetimes)
		if status.Code(err) != codes.FailedPrecondition ||
			!strings.HasSuffix(err.Error(), admiralty.ErrCertificateLifetimeUnset.Error()+": "+test.missing) {
			t.Errorf("CreateDeviceCA() without the lifetime of %s = %v", test.missing, err)
		}
	}
}

func TestCreateDeviceCADeniesACallerOffTheSocket(t *testing.T) {
	if err := createDeviceCA(t.Context(), t, lifetimes); status.Code(err) != codes.PermissionDenied {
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

// The record has to survive a restart, so systemd has to keep its folder.
func TestServiceUnitKeepsTheRecord(t *testing.T) {
	unit, err := os.ReadFile("../../os/systemd/sovereignite-admiralty.service")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(unit), "\n")
	folder := strings.TrimPrefix(filepath.Dir(recordPath), "/var/lib/")
	for _, want := range []string{"StateDirectory=" + folder, "StateDirectoryMode=0700"} {
		if !slices.Contains(lines, want) {
			t.Errorf("the unit has no %s", want)
		}
	}
}

// The port takes IPv4 and IPv6 connections until the program ends.
func TestTheNetworkPortOpensOnceAndClosesAtTheEnd(t *testing.T) {
	directory, err := os.MkdirTemp("", "a")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(directory) }()
	path := filepath.Join(directory, "a.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	ended := make(chan error, 1)
	go func() {
		ended <- serve(ctx, configuration(admiralty.NewMemoryStore(), untouchedKeys{t}, lifetimes),
			func(ctx context.Context, register func(*grpc.Server)) error {
				return socket.ServeListener(ctx, listener, register)
			},
		)
	}()
	connection, err := socket.DialPath(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connection.Close() }()
	owner, err := pb.NewTrustClient(connection).GetOwner(t.Context(), &emptypb.Empty{})
	if err != nil || owner.GetOwnerSpiffeId() != "" {
		t.Errorf("GetOwner() = %v, %v", owner, err)
	}
	ports := pb.NewNetworkPortClient(connection)
	first, err := ports.OpenPort(t.Context(), &emptypb.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	second, err := ports.OpenPort(t.Context(), &emptypb.Empty{})
	if err != nil || second.GetPort() != first.GetPort() || first.GetPort() == 0 {
		t.Errorf("OpenPort() = %v, then %v, %v", first, second, err)
	}
	addresses := []string{
		net.JoinHostPort("127.0.0.1", strconv.Itoa(int(first.GetPort()))),
		net.JoinHostPort("::1", strconv.Itoa(int(first.GetPort()))),
	}
	for _, address := range addresses {
		application, err := net.Dial("tcp", address)
		if err != nil {
			t.Errorf("connect to %s: %v", address, err)
			continue
		}
		defer func() { _ = application.Close() }()
	}
	stop()
	select {
	case err := <-ended:
		if err != nil {
			t.Errorf("serve() = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the program waits for a connection that sends nothing")
	}
	for _, address := range addresses {
		if application, err := net.Dial("tcp", address); err == nil {
			_ = application.Close()
			t.Errorf("%s is still open", address)
		}
	}
}
