// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package admiralty

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/sovereignite/armory"
	"github.com/sovereignite/signal/network/networktest"
	pb "github.com/sovereignite/signal/v1"
)

// networkMachine is a machine with an open port.
type networkMachine struct {
	identity DeviceIdentity
	keys     *softwareKeyManager
	server   *TrustServer
	setup    pb.TrustClient // over the Unix socket
	address  string         // of the port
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
	port, err := server.NewPort(networktest.OnLoopback)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(port.Close)
	answer, err := port.OpenPort(t.Context(), &emptypb.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	if answer.GetService() != "admiralty" {
		t.Errorf("the port is that of %q", answer.GetService())
	}
	return &networkMachine{
		identity: identity,
		keys:     keys,
		server:   server,
		setup:    pb.NewTrustClient(serveTrust(t, server, unixListener(t))),
		address:  net.JoinHostPort("127.0.0.1", strconv.Itoa(int(answer.GetPort()))),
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

// dial connects to the machine's port as an application that knows the machine's
// name.
func (m *networkMachine) dial(t *testing.T, application DeviceIdentity, key *ecdsa.PrivateKey) pb.TrustClient {
	t.Helper()
	return m.dialWith(t, tls.Certificate{
		Certificate: [][]byte{applicationCertificate(t, application, key).Raw},
		PrivateKey:  key,
	})
}

func (m *networkMachine) dialWith(t *testing.T, certificate tls.Certificate) pb.TrustClient {
	t.Helper()
	connection, err := grpc.NewClient(
		"passthrough:///"+m.address,
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			MinVersion:         tls.VersionTLS13,
			Certificates:       []tls.Certificate{certificate},
			InsecureSkipVerify: true, //nolint:gosec // VerifyConnection checks the name.
			VerifyConnection: func(state tls.ConnectionState) error {
				machine := state.PeerCertificates[0]
				if len(machine.URIs) != 1 || machine.URIs[0].String() != m.identity.SPIFFEID {
					return errors.New("another machine answered")
				}
				return checkIdentityKey(machine.PublicKey, m.identity)
			},
		})),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	return pb.NewTrustClient(connection)
}

func (m *networkMachine) adopt(
	t *testing.T,
	client pb.TrustClient,
	options ...grpc.CallOption,
) (*pb.AdoptDeviceResponse, error) {
	t.Helper()
	return client.AdoptDevice(t.Context(), &pb.AdoptDeviceRequest{PeerId: m.identity.PeerID}, options...)
}

func TestTheNetworkReachesOnlyAdoptDevice(t *testing.T) {
	machine := newNetworkMachine(t)
	machine.createDeviceCA(t)
	application, key := testIdentity(t)
	client := machine.dial(t, application, key)

	if _, err := machine.adopt(t, client); err != nil {
		t.Errorf("AdoptDevice() over the network = %v", err)
	}

	signed := len(machine.keys.requests)
	for name, call := range map[string]func() error{
		"CreateDeviceCA": func() error {
			_, err := client.CreateDeviceCA(t.Context(), deviceCARequest(machine.identity))
			return err
		},
		"IssueMeshCA": func() error {
			_, err := client.IssueMeshCA(t.Context(), &pb.IssueMeshCARequest{
				CertificateRequestDer: meshRequest(t, ecdsaKey(t, elliptic.P384())),
			})
			return err
		},
		"GetOwner": func() error {
			_, err := client.GetOwner(t.Context(), &emptypb.Empty{})
			return err
		},
		"GetMachineCertificate": func() error {
			_, err := client.GetMachineCertificate(t.Context(), &emptypb.Empty{})
			return err
		},
		"GetTrustRelationships": func() error {
			_, err := client.GetTrustRelationships(t.Context(), &emptypb.Empty{})
			return err
		},
		"RevokeTrust": func() error {
			_, err := client.RevokeTrust(t.Context(), &pb.RevokeTrustRequest{RelationshipId: "a"})
			return err
		},
		"Federate": func() error {
			_, err := client.Federate(t.Context(), &pb.FederateRequest{RemoteTrustDomain: "a"})
			return err
		},
	} {
		if err := call(); status.Code(err) != codes.Unimplemented {
			t.Errorf("%s() over the network = %v, want Unimplemented", name, err)
		}
	}
	if len(machine.keys.requests) != signed {
		t.Error("a call over the network asked armory for a certificate")
	}
}

func TestThePortHasTheMachinesNewestCertificate(t *testing.T) {
	machine := newNetworkMachine(t)
	application, key := testIdentity(t)
	if _, err := machine.adopt(t, machine.dial(t, application, key)); status.Code(err) != codes.Unavailable {
		t.Errorf("AdoptDevice() before CreateDeviceCA() = %v, want no connection", err)
	}
	if answer, err := machine.setup.GetMachineCertificate(
		t.Context(),
		&emptypb.Empty{},
	); status.Code(err) != codes.FailedPrecondition {
		t.Errorf("GetMachineCertificate() before CreateDeviceCA() = %v, %v", answer, err)
	}

	chain := func(client pb.TrustClient) [][]byte {
		t.Helper()
		var server peer.Peer
		if _, err := machine.adopt(t, client, grpc.Peer(&server)); err != nil {
			t.Fatal(err)
		}
		var shown [][]byte
		for _, certificate := range server.AuthInfo.(credentials.TLSInfo).State.PeerCertificates {
			shown = append(shown, certificate.Raw)
		}
		return shown
	}
	var last [][]byte
	for range 2 {
		created := machine.createDeviceCA(t)
		want := [][]byte{created.GetDeviceCertificateDer(), created.GetIssuingCaCertificateDer()}
		answer, err := machine.setup.GetMachineCertificate(t.Context(), &emptypb.Empty{})
		if err != nil || !slices.EqualFunc(answer.GetCertificateChainDer(), want, bytes.Equal) {
			t.Errorf("GetMachineCertificate() is not what CreateDeviceCA() returned: %v", err)
		}
		if !slices.EqualFunc(chain(machine.dial(t, application, key)), want, bytes.Equal) {
			t.Error("a new connection did not get the newest certificates")
		}
		if last != nil && bytes.Equal(last[0], want[0]) {
			t.Fatal("the second call returned the same machine certificate")
		}
		last = want
	}
	for _, certificate := range last {
		if _, err := x509.ParseCertificate(certificate); err != nil {
			t.Error(err)
		}
	}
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

	owner, ownerKey := testIdentity(t)
	stranger, strangerKey := testIdentity(t)
	ownerClient, strangerClient := machine.dial(t, owner, ownerKey), machine.dial(t, stranger, strangerKey)
	_, err := strangerClient.AdoptDevice(t.Context(), &pb.AdoptDeviceRequest{PeerId: owner.PeerID})
	if status.Code(err) != codes.InvalidArgument || !strings.Contains(err.Error(), identity.PeerID) {
		t.Errorf("AdoptDevice() for another machine = %v", err)
	}
	first, err := machine.adopt(t, ownerClient)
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
		// Every connection has a new certificate for the same key.
		for range 2 {
			if answer, err := machine.adopt(t, machine.dial(t, owner, ownerKey)); err != nil || !proto.Equal(answer, first) {
				t.Errorf("AdoptDevice() by the owner%s = %v, %v", name, answer, err)
			}
		}
		if _, err := machine.adopt(t, machine.dial(t, stranger, strangerKey)); status.Code(err) != codes.PermissionDenied {
			t.Errorf("AdoptDevice() by somebody else%s = %v, want PermissionDenied", name, err)
		}
		if got := ownerOf(t, machine.setup); got != owner.SPIFFEID {
			t.Errorf("the owner%s is %s, want %s", name, got, owner.SPIFFEID)
		}
	}
	if _, err := machine.adopt(t, strangerClient); status.Code(err) != codes.PermissionDenied {
		t.Errorf("AdoptDevice() on a connection from before the adoption = %v, want PermissionDenied", err)
	}
}

// The port lets all of them pass, because none is the owner yet.
func TestOneOfSeveralApplicationsGetsTheMachine(t *testing.T) {
	machine := newNetworkMachine(t)
	machine.createDeviceCA(t)
	results := make(chan error)
	for range 8 {
		application, key := testIdentity(t)
		state := testTLSState(t, application, key)
		go func() {
			_, err := machine.server.AdoptDevice(
				peerContextWithTLS(state),
				&pb.AdoptDeviceRequest{PeerId: machine.identity.PeerID},
			)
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
	owner, key := testIdentity(t)
	client := machine.dial(t, owner, key)
	created := make(chan error)
	go func() {
		_, err := machine.setup.CreateDeviceCA(t.Context(), deviceCARequest(identity))
		created <- err
	}()
	// The root CA's certificate is the first one that the call asks for.
	time.Sleep(60 * time.Millisecond)
	if _, err := machine.adopt(t, client); err != nil {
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
