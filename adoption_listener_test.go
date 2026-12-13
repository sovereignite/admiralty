// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package admiralty

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/sovereignite/armory"
	pb "github.com/sovereignite/signal/v1"
)

func listenOnLoopback() (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }

// networkMachine is a machine after its first CreateDeviceCA call, which came
// over the Unix socket.
type networkMachine struct {
	identity DeviceIdentity
	keys     *softwareKeyManager
	setup    pb.TrustClient
	answer   *pb.CreateDeviceCAResponse
}

func newNetworkMachine(t *testing.T) *networkMachine {
	t.Helper()
	identity, keys := hsmMachine(t)
	machine := &networkMachine{
		identity: identity,
		keys:     keys,
		setup:    startTrust(t, keys, unixListener(t)),
	}
	machine.answer = machine.createDeviceCA(t)
	return machine
}

func (m *networkMachine) createDeviceCA(t *testing.T) *pb.CreateDeviceCAResponse {
	t.Helper()
	answer, err := m.setup.CreateDeviceCA(t.Context(), deviceCARequest(m.identity))
	if err != nil {
		t.Fatal(err)
	}
	return answer
}

// application is a client's certificate and key, signed by the given CA.
func application(
	t *testing.T,
	issuerDER []byte,
	issuerKey crypto.Signer,
) (DeviceIdentity, tls.Certificate) {
	t.Helper()
	identity, private := testIdentity(t)
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		t.Fatal(err)
	}
	name, err := url.Parse(identity.SPIFFEID)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: identity.SPIFFEID},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		URIs:                  []*url.URL{name},
	}, issuer, private.Public(), issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	return identity, tls.Certificate{Certificate: [][]byte{encoded, issuerDER}, PrivateKey: private}
}

// knownApplication has a certificate under the machine's own root.
func (m *networkMachine) knownApplication(t *testing.T) tls.Certificate {
	t.Helper()
	_, certificate := application(
		t,
		m.answer.GetIssuingCaCertificateDer(),
		m.keys.keys[armory.RoleDeviceIssuingCA],
	)
	return certificate
}

// dial connects to the machine's port as an application that trusts the
// machine's root. The machine's certificate has no DNS name.
func (m *networkMachine) dial(t *testing.T, certificates ...tls.Certificate) pb.TrustClient {
	t.Helper()
	root, err := x509.ParseCertificate(m.answer.GetCaCertificateDer())
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	return dialWith(t, m.answer.GetAdoptionPort(), credentials.NewTLS(&tls.Config{
		MinVersion:         tls.VersionTLS13,
		Certificates:       certificates,
		InsecureSkipVerify: true, //nolint:gosec // VerifyConnection checks the chain and the name.
		VerifyConnection: func(state tls.ConnectionState) error {
			issuers := x509.NewCertPool()
			for _, certificate := range state.PeerCertificates[1:] {
				issuers.AddCert(certificate)
			}
			machine := state.PeerCertificates[0]
			if len(machine.URIs) != 1 || machine.URIs[0].String() != m.identity.SPIFFEID {
				return errors.New("another machine answered")
			}
			_, err := machine.Verify(x509.VerifyOptions{Roots: roots, Intermediates: issuers})
			return err
		},
	}))
}

func dialWith(t *testing.T, port uint32, transport credentials.TransportCredentials) pb.TrustClient {
	t.Helper()
	connection, err := grpc.NewClient(
		"passthrough:///"+net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))),
		grpc.WithTransportCredentials(transport),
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
	client := machine.dial(t, machine.knownApplication(t))

	// No policy for adoption is set, and that is AdoptDevice's own answer.
	_, err := machine.adopt(t, client)
	if status.Code(err) != codes.PermissionDenied ||
		!strings.Contains(err.Error(), ErrAuthorizationUnavailable.Error()) {
		t.Errorf("AdoptDevice() over the network = %v", err)
	}

	signed := len(machine.keys.requests)
	for name, call := range map[string]func() error{
		"CreateDeviceCA": func() error {
			_, err := client.CreateDeviceCA(t.Context(), deviceCARequest(machine.identity))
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

func TestTheNetworkListenerRefusesUnknownClients(t *testing.T) {
	machine := newNetworkMachine(t)
	other := newNetworkMachine(t)
	known := machine.knownApplication(t)
	for name, client := range map[string]pb.TrustClient{
		"no certificate":                        machine.dial(t),
		"a certificate under another root":      machine.dial(t, other.knownApplication(t)),
		"a certificate without its private key": machine.dial(t, tls.Certificate{Certificate: known.Certificate, PrivateKey: other.keys.keys[armory.RoleDeviceIPNSIdentity]}),
		"no TLS":                                dialWith(t, machine.answer.GetAdoptionPort(), insecure.NewCredentials()),
		"TLS 1.2": dialWith(t, machine.answer.GetAdoptionPort(), credentials.NewTLS(&tls.Config{
			MinVersion:         tls.VersionTLS12,
			MaxVersion:         tls.VersionTLS12,
			Certificates:       []tls.Certificate{known},
			InsecureSkipVerify: true, //nolint:gosec // Only the version matters here.
		})),
	} {
		if _, err := machine.adopt(t, client); status.Code(err) != codes.Unavailable {
			t.Errorf("AdoptDevice() with %s = %v, want no connection", name, err)
		}
	}
}

func TestANewConnectionGetsTheNewMachineCertificate(t *testing.T) {
	machine := newNetworkMachine(t)
	application := machine.knownApplication(t)
	old := machine.dial(t, application)
	certificate := func(client pb.TrustClient) []byte {
		var server peer.Peer
		if _, err := machine.adopt(t, client, grpc.Peer(&server)); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("AdoptDevice() = %v", err)
		}
		return server.AuthInfo.(credentials.TLSInfo).State.PeerCertificates[0].Raw
	}
	if !bytes.Equal(certificate(old), machine.answer.GetDeviceCertificateDer()) {
		t.Error("the first connection got another certificate than setup")
	}

	renewed := machine.createDeviceCA(t)
	if renewed.GetAdoptionPort() != machine.answer.GetAdoptionPort() || renewed.GetAdoptionPort() == 0 {
		t.Errorf("the port changed from %d to %d", machine.answer.GetAdoptionPort(), renewed.GetAdoptionPort())
	}
	if bytes.Equal(renewed.GetDeviceCertificateDer(), machine.answer.GetDeviceCertificateDer()) {
		t.Fatal("the second call returned the same machine certificate")
	}
	if !bytes.Equal(certificate(machine.dial(t, application)), renewed.GetDeviceCertificateDer()) {
		t.Error("a new connection did not get the new certificate")
	}
	if !bytes.Equal(certificate(old), machine.answer.GetDeviceCertificateDer()) {
		t.Error("the old connection ended")
	}
}

func TestAdoptionOverTheNetwork(t *testing.T) {
	local, localPrivate := testIdentity(t)
	keys := newSoftwareKeyManager(t, localPrivate)
	server := NewTrustServerForSetup(func(ctx context.Context, identity DeviceIdentity) (*Service, error) {
		service, err := NewService(ServiceConfig{
			Identity:   identity,
			Store:      NewMemoryStore(),
			KeyManager: keys,
			Policy: AuthorizationPolicyFunc(func(
				ctx context.Context,
				intent AuthorizationIntent,
			) (AuthorizationGrant, error) {
				if intent.Operation != OperationAdopt {
					return testSetupPolicy.Authorize(ctx, intent)
				}
				return AuthorizationGrant{
					GrantID:           rand.Text(),
					ExpectedRevision:  intent.CurrentRevision,
					ExpiresAt:         time.Now().Add(time.Minute),
					OwnershipRole:     OwnershipRoleOwner,
					RelationshipPhase: RelationshipPhaseAuthorized,
				}, nil
			}),
			PublicSnapshotBuilder:       &testBuilder{},
			MaximumGrantLifetime:        10 * time.Minute,
			MaximumCertificateLifetimes: testLifetimes,
		})
		if err != nil {
			return nil, err
		}
		return service, service.Open(ctx)
	}, listenOnLoopback)
	defer server.Close()
	setup := callerContext(&net.UnixAddr{Net: "unix"})
	answer, err := server.CreateDeviceCA(setup, deviceCARequest(local))
	if err != nil {
		t.Fatal(err)
	}
	machine := &networkMachine{identity: local, keys: keys, answer: answer}
	owner, certificate := application(
		t,
		answer.GetIssuingCaCertificateDer(),
		keys.keys[armory.RoleDeviceIssuingCA],
	)
	adopted, err := machine.adopt(t, machine.dial(t, certificate))
	if err != nil {
		t.Fatal(err)
	}
	if adopted.GetRelationship().GetSpiffeId() != owner.SPIFFEID {
		t.Errorf("the owner is %s, want %s", adopted.GetRelationship().GetSpiffeId(), owner.SPIFFEID)
	}
	after, err := server.CreateDeviceCA(setup, deviceCARequest(local))
	if err != nil {
		t.Fatal(err)
	}
	if after.GetAdoptionState() != pb.AdoptionState_ADOPTION_STATE_ADOPTED {
		t.Errorf("the adoption state is %v", after.GetAdoptionState())
	}
}

func TestCreateDeviceCAFailsWithoutItsListener(t *testing.T) {
	local, localPrivate := testIdentity(t)
	failure := errors.New("no socket")
	server := NewTrustServerForSetup(
		setupService(newSoftwareKeyManager(t, localPrivate)),
		func() (net.Listener, error) {
			if failure != nil {
				return nil, failure
			}
			return listenOnLoopback()
		},
	)
	defer server.Close()
	setup := callerContext(&net.UnixAddr{Net: "unix"})
	if answer, err := server.CreateDeviceCA(setup, deviceCARequest(local)); status.Code(err) != codes.Internal ||
		!strings.Contains(err.Error(), "listen for AdoptDevice: no socket") || answer != nil {
		t.Fatalf("CreateDeviceCA() without a listener = %v, %v", answer, err)
	}
	failure = nil
	answer, err := server.CreateDeviceCA(setup, deviceCARequest(local))
	if err != nil || answer.GetAdoptionPort() == 0 {
		t.Fatalf("CreateDeviceCA() = port %d, %v", answer.GetAdoptionPort(), err)
	}
}

// countingHandshakes remembers the largest number of signatures at one time.
type countingHandshakes struct {
	*softwareKeyManager

	running atomic.Int32
	most    atomic.Int32
}

func (m *countingHandshakes) SignHandshake(ctx context.Context, transcriptHash []byte) ([]byte, error) {
	if running := m.running.Add(1); running > m.most.Load() {
		m.most.Store(running)
	}
	defer m.running.Add(-1)
	time.Sleep(10 * time.Millisecond)
	return m.softwareKeyManager.SignHandshake(ctx, transcriptHash)
}

func TestOneHandshakeIsSignedAtATime(t *testing.T) {
	local, localPrivate := testIdentity(t)
	keys := &countingHandshakes{softwareKeyManager: newSoftwareKeyManager(t, localPrivate)}
	setup := startTrust(t, keys, unixListener(t))
	answer, err := setup.CreateDeviceCA(t.Context(), deviceCARequest(local))
	if err != nil {
		t.Fatal(err)
	}
	machine := &networkMachine{identity: local, keys: keys.softwareKeyManager, answer: answer}
	application := machine.knownApplication(t)
	results := make(chan error)
	for range 8 {
		client := machine.dial(t, application)
		go func() {
			_, err := client.AdoptDevice(t.Context(), &pb.AdoptDeviceRequest{PeerId: local.PeerID})
			results <- err
		}()
	}
	for range 8 {
		if err := <-results; status.Code(err) != codes.PermissionDenied {
			t.Errorf("AdoptDevice() = %v", err)
		}
	}
	if most := keys.most.Load(); most != 1 {
		t.Errorf("armory had %d signatures to make at one time", most)
	}
}

// The identity key signs the message of a TLS 1.3 server and nothing else.
func TestHandshakeSignerSignsOnlyHandshakes(t *testing.T) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := &softwareKeyManager{keys: map[armory.Role]crypto.Signer{armory.RoleDeviceIPNSIdentity: private}}
	signer := handshakeSigner{
		ctx:    t.Context(),
		keys:   keys,
		public: private.Public(),
		turn:   make(chan struct{}, 1),
	}
	server := strings.Repeat(" ", 64) + "TLS 1.3, server CertificateVerify\x00" + strings.Repeat("h", 32)
	for name, test := range map[string]struct {
		message string
		valid   bool
	}{
		"a server's handshake": {server, true},
		"a client's handshake": {strings.Replace(server, "server", "client", 1), false},
		"another text":         {"a certificate", false},
	} {
		signature, err := crypto.SignMessage(signer, rand.Reader, []byte(test.message), crypto.SHA256)
		if (err == nil) != test.valid {
			t.Errorf("signing %s: %v", name, err)
		}
		digest := crypto.SHA256.New()
		digest.Write([]byte(test.message))
		if test.valid && !ecdsa.VerifyASN1(&private.PublicKey, digest.Sum(nil), signature) {
			t.Errorf("the signature of %s is wrong", name)
		}
	}
	if _, err := signer.Sign(rand.Reader, make([]byte, 32), crypto.SHA256); err == nil {
		t.Error("Sign() signed a digest")
	}
}
