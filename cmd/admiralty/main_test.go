// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sovereignite/admiralty"
	"github.com/sovereignite/armory"
	"github.com/sovereignite/galley"
	"github.com/sovereignite/signal/socket"
	pb "github.com/sovereignite/signal/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

// recordVariable makes the test binary run as the program, with its record in the
// file the variable names.
const recordVariable = "ADMIRALTY_TEST_RECORD"

func TestMain(m *testing.M) {
	record := os.Getenv(recordVariable)
	if record == "" {
		os.Exit(m.Run())
	}
	// systemd sets LISTEN_PID between fork and exec; a Go parent cannot.
	if err := os.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid())); err != nil {
		panic(err)
	}
	if err := run(nil, record); err != nil {
		panic(err)
	}
}

// commitOwner writes a record with an owner to the file at path and returns the
// owner. The machine's own SPIFFE ID stands in for that of the user's application.
func commitOwner(t *testing.T, path string) string {
	t.Helper()
	identity, err := admiralty.DeriveDeviceIdentity(
		galley.CanonicalTestVectorIPNS,
		galley.CanonicalTestVectorPeerID,
	)
	if err != nil {
		t.Fatal(err)
	}
	record, err := admiralty.NewMemoryStore().Load()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	relationship := admiralty.RelationshipRecord{
		ID:                strings.Repeat("a", 64),
		TargetPeerID:      identity.PeerID,
		PrincipalSPIFFEID: identity.SPIFFEID,
		Role:              admiralty.OwnershipRoleOwner,
		Phase:             admiralty.RelationshipPhaseAuthorized,
		Generation:        1,
		EstablishedAt:     now,
		UpdatedAt:         now,
	}
	record.Revision = 1
	record.Identity = identity
	record.Relationships[relationship.ID] = relationship
	store, err := admiralty.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Commit(0, record); err != nil {
		t.Fatal(err)
	}
	return relationship.PrincipalSPIFFEID
}

// ownerFromProgram starts the program, asks it for the owner and stops it.
func ownerFromProgram(t *testing.T, listener *os.File, socketPath, record string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	program := exec.CommandContext(ctx, os.Args[0])
	program.Env = append(os.Environ(), recordVariable+"="+record, "LISTEN_FDS=1")
	program.ExtraFiles = []*os.File{listener}
	program.Stderr = os.Stderr
	if err := program.Start(); err != nil {
		t.Fatal(err)
	}
	connection, err := socket.DialPath(socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connection.Close() }()
	owner, err := pb.NewTrustClient(connection).GetOwner(ctx, &emptypb.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	if err := program.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := program.Wait(); err != nil {
		t.Fatalf("the program ended with %v", err)
	}
	return owner.GetOwnerSpiffeId()
}

func TestTheOwnerSurvivesARestartOfTheProgram(t *testing.T) {
	// A socket path is limited to about 100 bytes, t.TempDir() can be longer.
	directory, err := os.MkdirTemp("", "a")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(directory) }()
	socketPath := filepath.Join(directory, "a.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	file, err := listener.File()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()

	record := filepath.Join(directory, "trust.json")
	want := commitOwner(t, record)
	for _, start := range []string{"first", "second"} {
		if got := ownerFromProgram(t, file, socketPath, record); got != want {
			t.Errorf("GetOwner() after the %s start = %q, want %q", start, got, want)
		}
	}
}

func TestRunNeedsItsSocket(t *testing.T) {
	if err := run(nil, recordPath); !errors.Is(err, socket.ErrNotActivated) {
		t.Fatalf("run() = %v, want ErrNotActivated", err)
	}
}

func TestRunRejectsArguments(t *testing.T) {
	if err := run([]string{"extra"}, recordPath); err == nil || errors.Is(err, socket.ErrNotActivated) {
		t.Fatalf("run(extra) = %v", err)
	}
}

func TestRunRefusesLifetimesInTheWrongOrder(t *testing.T) {
	decided := lifetimes
	defer func() { lifetimes = decided }()
	lifetimes = admiralty.CertificateLifetimes{RootCA: time.Hour, IssuingCA: 2 * time.Hour, Device: time.Minute}
	if err := run(nil, recordPath); err == nil || errors.Is(err, socket.ErrNotActivated) {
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

func (k untouchedKeys) SignHandshake(context.Context, []byte, []byte) ([]byte, error) {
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
		{admiralty.CertificateLifetimes{}, "device root CA, issuing CA, mesh CA, device certificate, device client certificate"},
		{without(func(l *admiralty.CertificateLifetimes) { l.RootCA = 0 }), "device root CA"},
		{without(func(l *admiralty.CertificateLifetimes) { l.IssuingCA = 0 }), "issuing CA"},
		{without(func(l *admiralty.CertificateLifetimes) { l.MeshCA = 0 }), "mesh CA"},
		{without(func(l *admiralty.CertificateLifetimes) { l.Device = 0 }), "device certificate"},
		{without(func(l *admiralty.CertificateLifetimes) { l.DeviceClient = 0 }), "device client certificate"},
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

// The record has to survive a restart, so systemd has to keep its folder. The
// application has to reach the port, so systemd has to allow an IPv6 socket on it.
func TestServiceUnitKeepsTheRecordAndAllowsThePort(t *testing.T) {
	unit, err := os.ReadFile("../../os/systemd/sovereignite-admiralty.service")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(unit), "\n")
	folder := strings.TrimPrefix(filepath.Dir(recordPath), "/var/lib/")
	for _, want := range []string{
		"StateDirectory=" + folder,
		"StateDirectoryMode=0700",
		"SocketBindAllow=ipv6:tcp",
		"RestrictAddressFamilies=AF_UNIX AF_INET6",
	} {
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
		keys := untouchedKeys{t}
		ended <- serve(ctx, configuration(admiralty.NewMemoryStore(), keys, lifetimes), keys.SignHandshake, listener, nil)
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

// unitLines returns the lines of a unit in os/systemd that start with key=, without it.
func unitLines(t *testing.T, name, key string) []string {
	t.Helper()
	unit, err := os.ReadFile("../../os/systemd/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var values []string
	for line := range strings.Lines(string(unit)) {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), key+"="); ok {
			values = append(values, value)
		}
	}
	return values
}

// The cluster's socket reaches the program under the name that it looks for, and the
// kubernetes machine has /run/sovereignite/cluster bound in.
func TestClusterSocketUnitPassesTheClusterSocket(t *testing.T) {
	const unit = "sovereignite-admiralty-cluster.socket"
	for key, want := range map[string][]string{
		"ListenStream":       {"/run/sovereignite/cluster/admiralty.sock"},
		"FileDescriptorName": {clusterSocket},
		"Service":            {"sovereignite-admiralty.service"},
		"WantedBy":           {"sockets.target"},
	} {
		if got := unitLines(t, unit, key); !slices.Equal(got, want) {
			t.Errorf("%s in %s = %v, want %v", key, unit, got, want)
		}
	}
	want := []string{"sovereignite-admiralty.socket sovereignite-admiralty-cluster.socket"}
	if got := unitLines(t, "sovereignite-admiralty.service", "Sockets"); !slices.Equal(got, want) {
		t.Errorf("Sockets = %v, want %v", got, want)
	}
}

// The program answers the host's services on its socket and TLS on the cluster's
// socket.
func TestTheProgramTakesTheClusterSocket(t *testing.T) {
	directory, err := os.MkdirTemp("", "a")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(directory) }()
	var files []*os.File
	for _, name := range []string{"host.sock", "cluster.sock"} {
		path := filepath.Join(directory, name)
		listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = listener.Close() }()
		file, err := listener.File()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = file.Close() }()
		files = append(files, file)
	}
	record := filepath.Join(directory, "trust.json")
	want := commitOwner(t, record)

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	program := exec.CommandContext(ctx, os.Args[0])
	program.Env = append(os.Environ(),
		recordVariable+"="+record,
		"LISTEN_FDS=2",
		"LISTEN_FDNAMES=sovereignite-admiralty.socket:"+clusterSocket,
	)
	program.ExtraFiles = files
	program.Stderr = os.Stderr
	if err := program.Start(); err != nil {
		t.Fatal(err)
	}
	host, err := socket.DialPath(filepath.Join(directory, "host.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = host.Close() }()
	owner, err := pb.NewTrustClient(host).GetOwner(ctx, &emptypb.Empty{})
	if err != nil || owner.GetOwnerSpiffeId() != want {
		t.Errorf("GetOwner() on the host's socket = %v, %v, want %q", owner, err, want)
	}
	// The program answers TLS there: with no machine certificate yet, it refuses the
	// handshake with an alert instead of letting the call wait.
	cluster, err := grpc.NewClient(
		"unix://"+filepath.Join(directory, "cluster.sock"),
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: true,
		})),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cluster.Close() }()
	clusterCtx, clusterCancel := context.WithTimeout(ctx, 5*time.Second)
	defer clusterCancel()
	answer, err := pb.NewTrustClient(cluster).GetOwner(clusterCtx, &emptypb.Empty{})
	if err == nil || !strings.Contains(err.Error(), "remote error: tls") {
		t.Errorf("GetOwner() on the cluster's socket before CreateDeviceCA = %v, %v, want a TLS alert", answer, err)
	}
	if err := program.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := program.Wait(); err != nil {
		t.Fatalf("the program ended with %v", err)
	}
}
