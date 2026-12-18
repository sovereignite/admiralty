// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package admiralty

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/sovereignite/armory"
	"github.com/sovereignite/signal/network"
	pb "github.com/sovereignite/signal/v1"
)

// networkMachine is a machine that answers on its Unix socket.
type networkMachine struct {
	identity DeviceIdentity
	keys     *softwareKeyManager
	server   *TrustServer
	setup    pb.TrustClient // over the Unix socket
}

// newNetworkMachine returns a machine before its first CreateDeviceCA call.
func newNetworkMachine(t *testing.T) *networkMachine {
	t.Helper()
	identity, keys := hsmMachine(t)
	return openMachine(t, identity, keys, NewTrustServerForSetup(setupConfig(keys)))
}

func openMachine(
	t *testing.T,
	identity DeviceIdentity,
	keys *softwareKeyManager,
	server *TrustServer,
) *networkMachine {
	t.Helper()
	return &networkMachine{
		identity: identity,
		keys:     keys,
		server:   server,
		setup:    pb.NewTrustClient(serveTrust(t, server, unixListener(t))),
	}
}

func (m *networkMachine) createDeviceCA(t *testing.T) *pb.CreateDeviceCAResponse {
	t.Helper()
	answer, err := m.setup.CreateDeviceCA(t.Context(), deviceCARequest(m.identity))
	if err != nil {
		t.Fatal(err)
	}
	return answer
}

// adopt calls AdoptDevice as sovereignite-setup does for the application.
func (m *networkMachine) adopt(
	t *testing.T,
	application DeviceIdentity,
) (*pb.AdoptDeviceResponse, error) {
	t.Helper()
	return m.setup.AdoptDevice(t.Context(), &pb.AdoptDeviceRequest{
		PeerId:              m.identity.PeerID,
		ApplicationSpiffeId: application.SPIFFEID,
	})
}

func fileStore(t *testing.T, folder string) *FileStore {
	t.Helper()
	store, err := NewFileStore(filepath.Join(folder, "trust.json"))
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func ownerOf(t *testing.T, client pb.TrustClient) string {
	t.Helper()
	answer, err := client.GetOwner(t.Context(), &emptypb.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	return answer.GetOwnerSpiffeId()
}

func TestAnApplicationAdoptsTheMachine(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "admiralty")
	identity, keys := hsmMachine(t)
	config := setupConfig(keys)
	config.Store = fileStore(t, folder)
	machine := openMachine(t, identity, keys, NewTrustServerForSetup(config))
	if owner := ownerOf(t, machine.setup); owner != "" {
		t.Errorf("the owner before the first call is %q", owner)
	}
	if created := machine.createDeviceCA(t); created.GetAdoptionState() != pb.AdoptionState_ADOPTION_STATE_UNADOPTED {
		t.Errorf("the state before the adoption is %v", created.GetAdoptionState())
	}

	owner, _ := testIdentity(t)
	stranger, _ := testIdentity(t)
	_, err := machine.setup.AdoptDevice(t.Context(), &pb.AdoptDeviceRequest{
		PeerId:              owner.PeerID,
		ApplicationSpiffeId: stranger.SPIFFEID,
	})
	if status.Code(err) != codes.InvalidArgument || !strings.Contains(err.Error(), identity.PeerID) {
		t.Errorf("AdoptDevice() for another machine = %v", err)
	}
	first, err := machine.adopt(t, owner)
	if err != nil {
		t.Fatal(err)
	}
	relationship := first.GetRelationship()
	if first.GetState() != pb.AdoptionState_ADOPTION_STATE_ADOPTED ||
		relationship.GetSpiffeId() != owner.SPIFFEID ||
		relationship.GetPeerId() != identity.PeerID ||
		relationship.GetTrustDomain() != identity.TrustDomain {
		t.Errorf("AdoptDevice() = %v", first)
	}

	// After a restart, and before armory has its PIN.
	config.Store = fileStore(t, folder)
	config.KeyManager = untouchedKeyManager{t}
	restarted := NewTrustServerForSetup(config)
	answer, err := restarted.GetOwner(t.Context(), &emptypb.Empty{})
	if err != nil || answer.GetOwnerSpiffeId() != owner.SPIFFEID {
		t.Errorf("GetOwner() after a restart = %v, %v", answer, err)
	}
	config.KeyManager = keys
	again := openMachine(t, identity, keys, NewTrustServerForSetup(config))
	if created := again.createDeviceCA(t); created.GetAdoptionState() != pb.AdoptionState_ADOPTION_STATE_ADOPTED {
		t.Errorf("the state after a restart is %v", created.GetAdoptionState())
	}

	for name, machine := range map[string]*networkMachine{"": machine, " after a restart": again} {
		if answer, err := machine.adopt(t, owner); err != nil || !proto.Equal(answer, first) {
			t.Errorf("AdoptDevice() by the owner%s = %v, %v", name, answer, err)
		}
		if _, err := machine.adopt(t, stranger); status.Code(err) != codes.PermissionDenied {
			t.Errorf("AdoptDevice() by somebody else%s = %v, want PermissionDenied", name, err)
		}
		if got := ownerOf(t, machine.setup); got != owner.SPIFFEID {
			t.Errorf("the owner%s is %s, want %s", name, got, owner.SPIFFEID)
		}
	}
}

func TestAdoptDeviceAfterARestartDoesNotWaitForCreateDeviceCA(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "admiralty")
	identity, keys := hsmMachine(t)
	start := func() *networkMachine {
		config := setupConfig(keys)
		config.Store = fileStore(t, folder)
		return openMachine(t, identity, keys, NewTrustServerForSetup(config))
	}
	owner, _ := testIdentity(t)

	machine := start()
	if _, err := machine.adopt(t, owner); status.Code(err) != codes.FailedPrecondition ||
		!strings.Contains(err.Error(), ErrNoDeviceCA.Error()) {
		t.Errorf("AdoptDevice() before the first CreateDeviceCA() = %v", err)
	}
	machine.createDeviceCA(t)

	if _, err := start().adopt(t, owner); err != nil {
		t.Fatalf("AdoptDevice() after a restart = %v", err)
	}
	if got := ownerOf(t, start().setup); got != owner.SPIFFEID {
		t.Errorf("the owner is %q, want %q", got, owner.SPIFFEID)
	}
}

func TestAdoptDeviceRefusesCallersOffTheSocket(t *testing.T) {
	machine := newNetworkMachine(t)
	machine.createDeviceCA(t)
	restarted := NewTrustServerForSetup(machine.server.config)
	application, _ := testIdentity(t)
	request := &pb.AdoptDeviceRequest{
		PeerId:              machine.identity.PeerID,
		ApplicationSpiffeId: application.SPIFFEID,
	}
	for name, ctx := range map[string]context.Context{
		"over TCP":         callerContext(&net.TCPAddr{IP: net.IPv6loopback, Port: 1}),
		"without a caller": t.Context(),
	} {
		for when, server := range map[string]*TrustServer{"": machine.server, " after a restart": restarted} {
			if answer, err := server.AdoptDevice(ctx, request); status.Code(err) != codes.PermissionDenied {
				t.Errorf("AdoptDevice() %s%s = %v, %v", name, when, answer, err)
			}
		}
	}
	if got := ownerOf(t, machine.setup); got != "" {
		t.Errorf("the owner is %q", got)
	}
}

// sovereignite-setup lets all of them pass, because none is the owner yet.
func TestOneOfSeveralApplicationsGetsTheMachine(t *testing.T) {
	machine := newNetworkMachine(t)
	machine.createDeviceCA(t)
	results := make(chan error)
	for range 8 {
		application, _ := testIdentity(t)
		go func() {
			_, err := machine.adopt(t, application)
			results <- err
		}()
	}
	adopted := 0
	for range 8 {
		switch err := <-results; status.Code(err) {
		case codes.OK:
			adopted++
		case codes.PermissionDenied:
		default:
			t.Errorf("AdoptDevice() = %v", err)
		}
	}
	if adopted != 1 {
		t.Errorf("%d applications adopted the machine", adopted)
	}
}

// slowKeyManager takes its time for a public key, as armory's hardware does.
type slowKeyManager struct{ *softwareKeyManager }

func (m slowKeyManager) Metadata(ctx context.Context, role armory.Role) (armory.KeyMetadata, error) {
	time.Sleep(40 * time.Millisecond)
	return m.softwareKeyManager.Metadata(ctx, role)
}

// The user adopts the machine while setup still asks for certificates.
func TestAdoptionDuringCreateDeviceCA(t *testing.T) {
	identity, keys := hsmMachine(t)
	machine := openMachine(t, identity, keys, NewTrustServerForSetup(setupConfig(slowKeyManager{keys})))
	machine.createDeviceCA(t)
	owner, _ := testIdentity(t)
	created := make(chan error)
	go func() {
		_, err := machine.setup.CreateDeviceCA(t.Context(), deviceCARequest(identity))
		created <- err
	}()
	// The root CA's certificate is the first one that the call asks for.
	time.Sleep(60 * time.Millisecond)
	if _, err := machine.adopt(t, owner); err != nil {
		t.Errorf("AdoptDevice() during CreateDeviceCA() = %v", err)
	}
	if err := <-created; err != nil {
		t.Errorf("CreateDeviceCA() during an adoption = %v", err)
	}
}

// brokenStore has a record that cannot be read.
type brokenStore struct{ *MemoryStore }

func (brokenStore) Load() (Snapshot, error) { return Snapshot{}, ErrStateRollback }

func TestNobodyOwnsTheMachineOnlyIfTheRecordSaysSo(t *testing.T) {
	config := setupConfig(untouchedKeyManager{t})
	config.Store = brokenStore{}
	answer, err := NewTrustServerForSetup(config).GetOwner(t.Context(), &emptypb.Empty{})
	if status.Code(err) != codes.Internal || answer != nil {
		t.Errorf("GetOwner() without a readable record = %v, %v", answer, err)
	}
}

// The port shows the machine's certificate, and armory signs the handshake with the
// key it is given: the key of that certificate.
func TestThePortSignsWithTheKeyOfTheMachinesCertificate(t *testing.T) {
	machine := newNetworkMachine(t)
	created := machine.createDeviceCA(t)
	port, err := machine.server.NewPort(machine.keys.SignHandshake, func(config *network.Config) {
		config.Listen = func() (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }
	})
	if err != nil {
		t.Fatal(err)
	}
	defer port.Close()
	number, err := port.Open()
	if err != nil {
		t.Fatal(err)
	}
	application, private := testIdentity(t)
	connection, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(number))), &tls.Config{
		MinVersion: tls.VersionTLS13,
		// The certificate is compared below. Its dates are those of the tests' clock.
		InsecureSkipVerify: true,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{applicationCertificate(t, application, private).Raw},
			PrivateKey:  private,
		}},
	})
	if err != nil {
		t.Fatalf("the handshake with the port: %v", err)
	}
	defer func() { _ = connection.Close() }()
	if shown := connection.ConnectionState().PeerCertificates[0].Raw; !bytes.Equal(shown, created.GetDeviceCertificateDer()) {
		t.Error("the port shows another certificate than the machine's")
	}
}

// A wrong name after a restart is refused before the record of the machine is
// replaced: the owner and the certificates stay.
func TestCreateDeviceCAWithAnotherNameKeepsTheRecord(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "admiralty")
	identity, keys := hsmMachine(t)
	config := setupConfig(keys)
	config.Store = fileStore(t, folder)
	machine := openMachine(t, identity, keys, NewTrustServerForSetup(config))
	machine.createDeviceCA(t)
	owner, _ := testIdentity(t)
	if _, err := machine.adopt(t, owner); err != nil {
		t.Fatal(err)
	}
	before, err := fileStore(t, folder).Load()
	if err != nil {
		t.Fatal(err)
	}

	config.Store = fileStore(t, folder)
	restarted := openMachine(t, identity, keys, NewTrustServerForSetup(config))
	other, _ := testIdentity(t)
	if _, err := restarted.setup.CreateDeviceCA(t.Context(), deviceCARequest(other)); status.Code(err) != codes.InvalidArgument {
		t.Errorf("CreateDeviceCA() with another name = %v, want InvalidArgument", err)
	}
	after, err := fileStore(t, folder).Load()
	if err != nil {
		t.Fatal(err)
	}
	if after.Revision != before.Revision || after.Identity != identity || ownerIn(after) != owner.SPIFFEID {
		t.Errorf("the record changed: revision %d, then %d; identity %v; owner %q",
			before.Revision, after.Revision, after.Identity, ownerIn(after))
	}
}
