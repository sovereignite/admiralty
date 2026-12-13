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
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/sovereignite/armory"
	"github.com/sovereignite/signal/socket"
	pb "github.com/sovereignite/signal/v1"
)

var testSetupPolicy = SetupPolicy{Lifetimes: testLifetimes}

var setupOperations = []Operation{
	OperationInitializeCA,
	OperationInitializeIssuingCA,
	OperationIssueMTLSCertificate,
}

func callerContext(address net.Addr) context.Context {
	return peer.NewContext(context.Background(), &peer.Peer{Addr: address})
}

func TestSetupPolicyAuthorizesOnlyTheSetupOperationsOnTheLocalSocket(t *testing.T) {
	t.Parallel()

	local := callerContext(&net.UnixAddr{Net: "unix"})
	remote := callerContext(&net.TCPAddr{IP: net.IPv6loopback, Port: 1})
	for _, operation := range []Operation{
		OperationAdopt,
		OperationRevokeRelationship,
		OperationInitializeCA,
		OperationInitializeIssuingCA,
		OperationIssueMTLSCertificate,
		OperationRevokeCertificate,
		OperationFederate,
		"unknown",
	} {
		intent := AuthorizationIntent{Operation: operation, CurrentRevision: 7}
		var want error
		if !slices.Contains(setupOperations, operation) {
			want = ErrAuthorizationUnavailable
		}
		if _, err := testSetupPolicy.Authorize(local, intent); !errors.Is(err, want) {
			t.Errorf("%s on the local socket = %v, want %v", operation, err, want)
		}
		if want == nil {
			want = ErrNotAuthorized
		}
		for name, ctx := range map[string]context.Context{
			"over TCP":         remote,
			"without a caller": context.Background(),
		} {
			if _, err := testSetupPolicy.Authorize(ctx, intent); !errors.Is(err, want) {
				t.Errorf("%s %s = %v, want %v", operation, name, err, want)
			}
		}
	}
}

// incompleteLifetimes maps what an error has to name to the lifetimes without it.
func incompleteLifetimes() map[string]CertificateLifetimes {
	noRoot, noIssuing, noDevice := testLifetimes, testLifetimes, testLifetimes
	noRoot.RootCA = 0
	noIssuing.IssuingCA = 0
	noDevice.Device = -time.Hour
	return map[string]CertificateLifetimes{
		"device root CA":     noRoot,
		"issuing CA":         noIssuing,
		"device certificate": noDevice,
		"device root CA, issuing CA, device certificate": {},
	}
}

func TestSetupPolicyNamesTheMissingLifetimeForEveryOperation(t *testing.T) {
	t.Parallel()

	ctx := callerContext(&net.UnixAddr{Net: "unix"})
	for missing, lifetimes := range incompleteLifetimes() {
		for _, operation := range setupOperations {
			_, err := SetupPolicy{Lifetimes: lifetimes}.Authorize(
				ctx,
				AuthorizationIntent{Operation: operation},
			)
			if !errors.Is(err, ErrCertificateLifetimeUnset) ||
				!strings.HasSuffix(err.Error(), ": "+missing) {
				t.Errorf("%s without the lifetime of %s = %v", operation, missing, err)
			}
		}
	}
}

// untouchedKeyManager fails the test on any call.
type untouchedKeyManager struct{ t *testing.T }

func (m untouchedKeyManager) Metadata(context.Context, armory.Role) (armory.KeyMetadata, error) {
	m.t.Error("the key manager was asked for a public key")
	return armory.KeyMetadata{}, errors.New("unexpected")
}

func (m untouchedKeyManager) IssueCertificate(
	context.Context,
	armory.CertificateRequest,
) ([]byte, error) {
	m.t.Error("the key manager was asked for a certificate")
	return nil, errors.New("unexpected")
}

// The key manager keeps the first root certificate it signs, so a missing
// lifetime of another certificate has to be found before that.
func TestCreateDeviceCAAsksForNothingWithoutAllThreeLimits(t *testing.T) {
	t.Parallel()

	local, _ := testIdentity(t)
	for missing, limits := range incompleteLifetimes() {
		service, err := NewService(ServiceConfig{
			Identity:                    local,
			Store:                       NewMemoryStore(),
			KeyManager:                  untouchedKeyManager{t},
			Policy:                      testSetupPolicy,
			MaximumGrantLifetime:        10 * time.Minute,
			MaximumCertificateLifetimes: limits,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := service.Open(t.Context()); err != nil {
			t.Fatal(err)
		}
		_, err = service.CreateDeviceCA(callerContext(&net.UnixAddr{Net: "unix"}))
		if !errors.Is(err, ErrCertificateLifetimeUnset) ||
			!strings.HasSuffix(err.Error(), ": "+missing) {
			t.Errorf("CreateDeviceCA() without the limit of %s = %v", missing, err)
		}
	}
}

// setupService is the service as cmd/admiralty configures it, without a public
// snapshot builder or a publisher, and with lifetimes.
func setupService(manager CertificateKeyManager) func(context.Context, DeviceIdentity) (*Service, error) {
	return func(ctx context.Context, identity DeviceIdentity) (*Service, error) {
		service, err := NewService(ServiceConfig{
			Identity:                    identity,
			Store:                       NewMemoryStore(),
			KeyManager:                  manager,
			Policy:                      testSetupPolicy,
			MaximumGrantLifetime:        10 * time.Minute,
			MaximumCertificateLifetimes: testLifetimes,
		})
		if err != nil {
			return nil, err
		}
		return service, service.Open(ctx)
	}
}

// startTrust serves one fresh trust service, as after a start of the machine.
func startTrust(t *testing.T, manager CertificateKeyManager, listener net.Listener) pb.TrustClient {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() {
		served <- socket.ServeListener(ctx, listener, func(server *grpc.Server) {
			pb.RegisterTrustServer(server, NewTrustServerForSetup(setupService(manager)))
		})
	}()
	target := "passthrough:///" + listener.Addr().String()
	if listener.Addr().Network() == "unix" {
		target = "unix://" + listener.Addr().String()
	}
	connection, err := grpc.NewClient(target, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = connection.Close()
		cancel()
		if err := <-served; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	return pb.NewTrustClient(connection)
}

func unixListener(t *testing.T) net.Listener {
	t.Helper()
	// A socket path is limited to about 100 bytes, t.TempDir() can be longer.
	directory, err := os.MkdirTemp("", "a")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	listener, err := net.Listen("unix", filepath.Join(directory, "a.sock"))
	if err != nil {
		t.Fatal(err)
	}
	return listener
}

func TestCreateDeviceCAOverTheLocalSocketAfterEveryStart(t *testing.T) {
	local, localPrivate := testIdentity(t)
	manager := newSoftwareKeyManager(t, localPrivate)
	// The key types of the HSM.
	for role, curve := range map[armory.Role]elliptic.Curve{
		armory.RoleDeviceRootCA:    elliptic.P521(),
		armory.RoleDeviceIssuingCA: elliptic.P384(),
	} {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		manager.keys[role] = key
	}
	request := &pb.CreateDeviceCARequest{IpnsName: local.CanonicalIPNS, PeerId: local.PeerID}

	var first *pb.CreateDeviceCAResponse
	for range 2 {
		response, err := startTrust(t, manager, unixListener(t)).CreateDeviceCA(t.Context(), request)
		if err != nil {
			t.Fatal(err)
		}
		if first == nil {
			first = response
		}
		// Whoever trusts the root certificate of the first start accepts the
		// machine after the second.
		root, err := x509.ParseCertificate(first.GetCaCertificateDer())
		if err != nil {
			t.Fatal(err)
		}
		issuing, err := x509.ParseCertificate(response.GetIssuingCaCertificateDer())
		if err != nil {
			t.Fatal(err)
		}
		device, err := x509.ParseCertificate(response.GetDeviceCertificateDer())
		if err != nil {
			t.Fatal(err)
		}
		roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
		roots.AddCert(root)
		intermediates.AddCert(issuing)
		chains, err := device.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates})
		if err != nil {
			t.Fatalf("verify against the first root certificate: %v", err)
		}
		if len(chains) != 1 || len(chains[0]) != 3 {
			t.Errorf("certificate chains = %v", chains)
		}
		for certificate, lifetime := range map[*x509.Certificate]time.Duration{
			root:    testLifetimes.RootCA,
			issuing: testLifetimes.IssuingCA,
			device:  testLifetimes.Device,
		} {
			if got := certificate.NotAfter.Sub(certificate.NotBefore); got != lifetime {
				t.Errorf("%s is valid for %s, want %s", certificate.Subject, got, lifetime)
			}
		}
		if response != first &&
			(!bytes.Equal(response.GetCaCertificateDer(), first.GetCaCertificateDer()) ||
				!bytes.Equal(response.GetIssuingCaCertificateDer(), first.GetIssuingCaCertificateDer())) {
			t.Error("the second start returned other CA certificates")
		}
		if response != first &&
			bytes.Equal(response.GetDeviceCertificateDer(), first.GetDeviceCertificateDer()) {
			t.Error("the second start returned the machine certificate of the first")
		}
	}
}

func TestCreateDeviceCAOverTCPIsDenied(t *testing.T) {
	local, localPrivate := testIdentity(t)
	manager := newSoftwareKeyManager(t, localPrivate)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, err = startTrust(t, manager, listener).CreateDeviceCA(
		t.Context(),
		&pb.CreateDeviceCARequest{IpnsName: local.CanonicalIPNS, PeerId: local.PeerID},
	)
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("CreateDeviceCA() over TCP = %v, want PermissionDenied", err)
	}
	if len(manager.requests) != 0 {
		t.Fatalf("%d certificates were issued", len(manager.requests))
	}
}

type movingClock struct{ now time.Time }

func (c *movingClock) Now() time.Time { return c.now }

// openAt opens a service without state, as after a start, whose serials begin
// at nextSerial.
func openAt(
	t *testing.T,
	identity DeviceIdentity,
	manager CertificateKeyManager,
	clock Clock,
	nextSerial uint64,
) *Service {
	t.Helper()
	store := NewMemoryStore()
	snapshot := emptySnapshot()
	snapshot.Identity = identity
	snapshot.Revision = 1
	snapshot.NextSerial = nextSerial
	if err := store.Commit(0, snapshot); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(ServiceConfig{
		Identity:   identity,
		Store:      store,
		KeyManager: manager,
		Policy: AuthorizationPolicyFunc(func(
			_ context.Context,
			intent AuthorizationIntent,
		) (AuthorizationGrant, error) {
			return AuthorizationGrant{
				GrantID:              "grant_" + string(intent.Operation) + clock.Now().Format("_20060102150405"),
				ExpectedRevision:     intent.CurrentRevision,
				ExpiresAt:            clock.Now().Add(time.Minute),
				CertificateNotBefore: clock.Now(),
				CertificateNotAfter:  clock.Now().Add(testLifetimes.of(intent.Operation)),
			}, nil
		}),
		Clock:                       clock,
		MaximumGrantLifetime:        10 * time.Minute,
		MaximumCertificateLifetimes: testLifetimes,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Open(t.Context()); err != nil {
		t.Fatal(err)
	}
	return service
}

func TestCreateDeviceCAAcceptsKeptCertificatesWithHigherSerials(t *testing.T) {
	t.Parallel()

	local, localPrivate := testIdentity(t)
	manager := newSoftwareKeyManager(t, localPrivate)
	clock := &movingClock{now: testNow}
	manager.clock = clock
	first, err := openAt(t, local, manager, clock, 1_000_000).CreateDeviceCA(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	clock.now = clock.now.Add(time.Hour)
	service := openAt(t, local, manager, clock, 1)
	second, err := service.CreateDeviceCA(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.RootCA, second.RootCA) || !bytes.Equal(first.IssuingCA, second.IssuingCA) {
		t.Fatal("the second start returned other CA certificates")
	}
	if err := checkValidNow(second.Device, clock.now); err != nil {
		t.Fatal(err)
	}
	snapshot, err := service.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.PendingCertificates) != 0 || len(snapshot.BurnedSerials) != 0 {
		t.Fatalf("pending = %v, burned = %v", snapshot.PendingCertificates, snapshot.BurnedSerials)
	}
}

func TestCreateDeviceCARenewsOnlyTheMachineCertificate(t *testing.T) {
	t.Parallel()

	local, localPrivate := testIdentity(t)
	manager := newSoftwareKeyManager(t, localPrivate)
	clock := &movingClock{now: testNow}
	manager.clock = clock
	service := openAt(t, local, manager, clock, 1)
	first, err := service.CreateDeviceCA(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	clock.now = testNow.Add(testLifetimes.Device + time.Hour)
	second, err := service.CreateDeviceCA(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.RootCA, second.RootCA) || !bytes.Equal(first.IssuingCA, second.IssuingCA) {
		t.Fatal("an expired machine certificate changed the CA certificates")
	}
	if err := checkValidNow(second.Device, clock.now); err != nil {
		t.Fatal(err)
	}

	// armory signs no other certificate for a CA key, so there is nothing to
	// return once one has expired, in this process or after a start.
	for _, test := range []struct {
		expired string
		after   time.Duration
	}{
		{"issuing CA", testLifetimes.IssuingCA},
		{"device root CA", testLifetimes.RootCA},
	} {
		clock.now = testNow.Add(test.after + time.Hour)
		for _, held := range []struct {
			service *Service
			message string
		}{
			{service, ErrCertificateNotValid.Error()},
			{openAt(t, local, manager, clock, 1), armory.ErrCertificateExpired.Error()},
		} {
			_, err := NewTrustServer(held.service).CreateDeviceCA(
				t.Context(),
				&pb.CreateDeviceCARequest{IpnsName: local.CanonicalIPNS, PeerId: local.PeerID},
			)
			if message := status.Convert(err).Message(); status.Code(err) != codes.FailedPrecondition ||
				!strings.HasPrefix(message, test.expired+": ") ||
				!strings.Contains(message, held.message) {
				t.Errorf("CreateDeviceCA() with an expired %s = %v", test.expired, err)
			}
		}
	}
}

// answeringKeyManager answers requests for one profile with a certificate of
// the test's own.
type answeringKeyManager struct {
	*softwareKeyManager

	profile string
	answer  []byte
}

func (m answeringKeyManager) IssueCertificate(
	ctx context.Context,
	request armory.CertificateRequest,
) ([]byte, error) {
	if request.Profile == m.profile {
		return m.answer, nil
	}
	return m.softwareKeyManager.IssueCertificate(ctx, request)
}

func TestCreateDeviceCARefusesAKeptCertificateThatDoesNotFit(t *testing.T) {
	t.Parallel()

	local, localPrivate := testIdentity(t)
	other, _ := testIdentity(t)
	manager := newSoftwareKeyManager(t, localPrivate)
	clock := &movingClock{now: testNow}
	good, err := openAt(t, local, manager, clock, 1).CreateDeviceCA(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	rootKey := manager.keys[armory.RoleDeviceRootCA]
	issuingKey := manager.keys[armory.RoleDeviceIssuingCA]
	otherKey := manager.keys[armory.RoleIstioCA]

	for _, ca := range []struct {
		name    string
		profile string
		kept    []byte
		key     crypto.Signer
	}{
		{"device root CA", armory.ProfileDeviceCA, good.RootCA, rootKey},
		{"issuing CA", armory.ProfileSubordinateCA, good.IssuingCA, issuingKey},
	} {
		for _, test := range []struct {
			name      string
			change    func(*x509.Certificate)
			publicKey crypto.Signer
			signer    crypto.Signer
			wantError bool
		}{
			{name: "unchanged"},
			{name: "another serial and validity", change: func(c *x509.Certificate) {
				c.SerialNumber = big.NewInt(99)
				c.NotAfter = c.NotAfter.Add(1000 * time.Hour)
			}},
			{name: "another trust domain", wantError: true, change: func(c *x509.Certificate) {
				c.Subject.CommonName = other.TrustDomain
			}},
			{name: "not a CA", wantError: true, change: func(c *x509.Certificate) {
				c.IsCA = false
				c.MaxPathLen, c.MaxPathLenZero = 0, false
				c.KeyUsage = x509.KeyUsageDigitalSignature
			}},
			{name: "another path length", wantError: true, change: func(c *x509.Certificate) {
				c.MaxPathLen, c.MaxPathLenZero = 2, false
			}},
			{name: "not valid yet", wantError: true, change: func(c *x509.Certificate) {
				c.NotBefore = testNow.Add(time.Minute)
			}},
			{name: "expired", wantError: true, change: func(c *x509.Certificate) {
				c.NotBefore = testNow.Add(-2 * time.Hour)
				c.NotAfter = testNow.Add(-time.Hour)
			}},
			{name: "for another key", wantError: true, publicKey: otherKey},
			{name: "signed by another key", wantError: true, signer: otherKey},
		} {
			template, err := x509.ParseCertificate(ca.kept)
			if err != nil {
				t.Fatal(err)
			}
			if test.change != nil {
				test.change(template)
			}
			template.RawSubject = nil
			publicKey, signer := ca.key, rootKey
			if test.publicKey != nil {
				publicKey = test.publicKey
			}
			if test.signer != nil {
				signer = test.signer
			}
			parent := &x509.Certificate{Subject: pkix.Name{
				CommonName:   local.TrustDomain,
				Organization: []string{"Sovereignite"},
			}}
			answer, err := x509.CreateCertificate(rand.Reader, template, parent, publicKey.Public(), signer)
			if err != nil {
				t.Fatal(err)
			}
			answering := answeringKeyManager{manager, ca.profile, answer}
			service := openAt(t, local, answering, clock, 1)
			// Take the issuing CA step alone: the test's answer is not the
			// certificate the software key manager checks the next request with.
			got, err := service.InitializeLocalCA(t.Context())
			if err == nil && ca.profile == armory.ProfileSubordinateCA {
				got, err = service.InitializeIssuingCA(t.Context())
			}
			if (err != nil) != test.wantError {
				t.Errorf("%s, %s: error = %v", ca.name, test.name, err)
			}
			if err == nil && !bytes.Equal(got, answer) {
				t.Errorf("%s, %s: another certificate was returned", ca.name, test.name)
			}
		}
	}
}
