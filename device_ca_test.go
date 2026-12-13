// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package admiralty

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/sovereignite/armory"
	pb "github.com/sovereignite/signal/v1"
)

func TestCreateDeviceCAKeepsTheCAsAndRenewsTheMachineCertificate(t *testing.T) {
	local, localPrivate := testIdentity(t)
	manager := newSoftwareKeyManager(t, localPrivate)
	policy := AuthorizationPolicyFunc(func(
		_ context.Context,
		intent AuthorizationIntent,
	) (AuthorizationGrant, error) {
		return grantFor(intent, fmt.Sprintf("create_device_ca_%04d", intent.CurrentRevision)), nil
	})
	server := NewTrustServerForSetup(ServiceConfig{
		Store:                       NewMemoryStore(),
		KeyManager:                  manager,
		Policy:                      policy,
		Clock:                       fixedClock{now: testNow},
		MaximumGrantLifetime:        time.Hour,
		MaximumCertificateLifetimes: testLifetimes,
	})
	stranger, strangerPrivate := testIdentity(t)
	if _, err := server.GetTrustRelationships(
		peerContextWithTLS(testTLSState(t, stranger, strangerPrivate)),
		&emptypb.Empty{},
	); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("GetTrustRelationships() before setup = %v, want FailedPrecondition", err)
	}

	request := &pb.CreateDeviceCARequest{IpnsName: local.CanonicalIPNS, PeerId: local.PeerID}
	first, err := server.CreateDeviceCA(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	if first.GetAdoptionState() != pb.AdoptionState_ADOPTION_STATE_UNADOPTED {
		t.Fatalf("adoption state = %v", first.GetAdoptionState())
	}
	ca, err := x509.ParseCertificate(first.GetCaCertificateDer())
	if err != nil {
		t.Fatal(err)
	}
	issuing, err := x509.ParseCertificate(first.GetIssuingCaCertificateDer())
	if err != nil {
		t.Fatal(err)
	}
	device, err := x509.ParseCertificate(first.GetDeviceCertificateDer())
	if err != nil {
		t.Fatal(err)
	}
	if err := issuing.CheckSignatureFrom(ca); err != nil {
		t.Fatal(err)
	}
	if err := device.CheckSignatureFrom(issuing); err != nil {
		t.Fatal(err)
	}
	if device.URIs[0].String() != local.SPIFFEID {
		t.Fatalf("device certificate is for %s", device.URIs[0])
	}

	second, err := server.CreateDeviceCA(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.GetCaCertificateDer(), second.GetCaCertificateDer()) ||
		!bytes.Equal(first.GetIssuingCaCertificateDer(), second.GetIssuingCaCertificateDer()) {
		t.Fatal("the second call returned other CA certificates")
	}
	if bytes.Equal(first.GetDeviceCertificateDer(), second.GetDeviceCertificateDer()) {
		t.Fatal("the second call returned the same machine certificate")
	}
	if manager.signed[armory.RoleDeviceRootCA] != 2 || manager.signed[armory.RoleDeviceIssuingCA] != 2 {
		t.Fatalf("signed %v", manager.signed)
	}

	other, _ := testIdentity(t)
	_, err = server.CreateDeviceCA(
		t.Context(),
		&pb.CreateDeviceCARequest{IpnsName: other.CanonicalIPNS, PeerId: other.PeerID},
	)
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("second identity = %v, want FailedPrecondition", err)
	}
}

func TestCreateDeviceCARejectsAnIdentityThatDoesNotMatch(t *testing.T) {
	local, _ := testIdentity(t)
	other, _ := testIdentity(t)
	server := setupServer(t, untouchedKeyManager{t})
	_, err := server.CreateDeviceCA(
		t.Context(),
		&pb.CreateDeviceCARequest{IpnsName: local.CanonicalIPNS, PeerId: other.PeerID},
	)
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("CreateDeviceCA() = %v, want InvalidArgument", err)
	}
}

// setupServer is the trust server as cmd/admiralty builds it, before its first
// call.
func setupServer(t *testing.T, manager CertificateKeyManager) *TrustServer {
	t.Helper()
	return NewTrustServerForSetup(setupConfig(manager))
}

func deviceCARequest(identity DeviceIdentity) *pb.CreateDeviceCARequest {
	return &pb.CreateDeviceCARequest{IpnsName: identity.CanonicalIPNS, PeerId: identity.PeerID}
}

func TestCreateDeviceCAAuthorizesEveryCall(t *testing.T) {
	local, localPrivate := testIdentity(t)
	other, _ := testIdentity(t)
	server := setupServer(t, newSoftwareKeyManager(t, localPrivate))
	setup := callerContext(&net.UnixAddr{Net: "unix"})
	if _, err := server.CreateDeviceCA(setup, deviceCARequest(local)); err != nil {
		t.Fatal(err)
	}
	for name, ctx := range map[string]context.Context{
		"over TCP":         callerContext(&net.TCPAddr{IP: net.IPv6loopback, Port: 1}),
		"without a caller": t.Context(),
	} {
		for _, identity := range []DeviceIdentity{local, other} {
			response, err := server.CreateDeviceCA(ctx, deviceCARequest(identity))
			if status.Code(err) != codes.PermissionDenied || response != nil {
				t.Errorf("CreateDeviceCA() %s after setup = %v, %v", name, response, err)
			}
		}
	}
	record, err := server.config.Store.Load()
	if err != nil || record.Identity != local || len(record.Certificates) != 1 {
		t.Errorf("a refused call changed the record: %v, %v", record.Identity, err)
	}
}

func TestARefusedCallDoesNotSetTheIdentity(t *testing.T) {
	local, localPrivate := testIdentity(t)
	other, _ := testIdentity(t)
	server := setupServer(t, newSoftwareKeyManager(t, localPrivate))
	_, err := server.CreateDeviceCA(
		callerContext(&net.TCPAddr{IP: net.IPv6loopback, Port: 1}),
		deviceCARequest(other),
	)
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("CreateDeviceCA() over TCP = %v", err)
	}
	setup := callerContext(&net.UnixAddr{Net: "unix"})
	if _, err := server.CreateDeviceCA(setup, deviceCARequest(local)); err != nil {
		t.Fatalf("CreateDeviceCA() after a refused call = %v", err)
	}
}

// armory keeps the first root certificate, so a wrong name in it stays.
func TestCreateDeviceCARefusesAnIdentityOfAnotherKey(t *testing.T) {
	local, localPrivate := testIdentity(t)
	other, _ := testIdentity(t)
	manager := newSoftwareKeyManager(t, localPrivate)
	server := setupServer(t, manager)
	setup := callerContext(&net.UnixAddr{Net: "unix"})
	_, err := server.CreateDeviceCA(setup, deviceCARequest(other))
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("CreateDeviceCA() for another key's identity = %v", err)
	}
	if len(manager.requests) != 0 {
		t.Errorf("%d certificates were requested", len(manager.requests))
	}
	if _, err := server.CreateDeviceCA(setup, deviceCARequest(local)); err != nil {
		t.Errorf("CreateDeviceCA() after a wrong identity = %v", err)
	}
}

// refusingKeyManager answers one of its two calls with an error.
type refusingKeyManager struct {
	*softwareKeyManager

	metadataErr error
}

func (m refusingKeyManager) Metadata(
	ctx context.Context,
	role armory.Role,
) (armory.KeyMetadata, error) {
	if m.metadataErr != nil {
		return armory.KeyMetadata{}, m.metadataErr
	}
	return m.softwareKeyManager.Metadata(ctx, role)
}

func TestAnErrorOfArmoryIsNotTheCallersMistake(t *testing.T) {
	local, localPrivate := testIdentity(t)
	setup := callerContext(&net.UnixAddr{Net: "unix"})
	for _, code := range []codes.Code{
		codes.PermissionDenied,
		codes.Unauthenticated,
		codes.InvalidArgument,
		codes.Unimplemented,
		codes.FailedPrecondition,
		codes.Unavailable,
	} {
		refusal := status.Error(code, "the reason")
		issuing := newSoftwareKeyManager(t, localPrivate)
		issuing.issueErr = refusal
		for call, manager := range map[string]CertificateKeyManager{
			"Metadata":         refusingKeyManager{newSoftwareKeyManager(t, localPrivate), refusal},
			"IssueCertificate": issuing,
		} {
			_, err := setupServer(t, manager).CreateDeviceCA(setup, deviceCARequest(local))
			if status.Code(err) != codes.Internal ||
				!strings.Contains(status.Convert(err).Message(), "armory: "+code.String()+": the reason") {
				t.Errorf("CreateDeviceCA() after %s from %s = %v", code, call, err)
			}
		}
	}
}

func TestTheUserHasToPrepareOrUnlockTheKeyHardware(t *testing.T) {
	local, localPrivate := testIdentity(t)
	for _, reason := range []pb.ErrorReason{
		pb.ErrorReason_ERROR_REASON_KEY_HARDWARE_NOT_PREPARED,
		pb.ErrorReason_ERROR_REASON_KEY_HARDWARE_LOCKED,
	} {
		refusal := pb.NewError(codes.FailedPrecondition, "the reason", &pb.ErrorDetail{Reason: reason})
		issuing := newSoftwareKeyManager(t, localPrivate)
		issuing.issueErr = refusal
		for call, manager := range map[string]CertificateKeyManager{
			"Metadata":         refusingKeyManager{newSoftwareKeyManager(t, localPrivate), refusal},
			"IssueCertificate": issuing,
		} {
			client := startTrust(t, manager, unixListener(t))
			_, err := client.CreateDeviceCA(t.Context(), deviceCARequest(local))
			if status.Code(err) != codes.FailedPrecondition ||
				pb.ErrorDetailOf(err).GetReason() != reason ||
				!strings.Contains(status.Convert(err).Message(), "armory: FailedPrecondition: the reason") {
				t.Errorf("CreateDeviceCA() after %v from %s = %v", reason, call, err)
			}
		}
	}
}

// The user can erase the key hardware from the application while admiralty runs.
func TestCreateDeviceCAAfterTheKeyHardwareWasErased(t *testing.T) {
	machine := newNetworkMachine(t)
	machine.createDeviceCA(t)
	before := machine.identity
	identity, keys := hsmMachine(t)
	if _, err := machine.setup.CreateDeviceCA(
		t.Context(),
		deviceCARequest(identity),
	); status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), before.PeerID) {
		t.Errorf("CreateDeviceCA() for another machine = %v", err)
	}

	machine.keys.keys, machine.keys.kept = keys.keys, keys.kept
	machine.identity = identity
	created := machine.createDeviceCA(t)
	root, err := x509.ParseCertificate(created.GetCaCertificateDer())
	if err != nil || root.Subject.CommonName != identity.TrustDomain {
		t.Errorf("the root after the keys were erased is %v, %v", root, err)
	}
	if _, err := machine.setup.CreateDeviceCA(t.Context(), deviceCARequest(before)); err == nil {
		t.Error("CreateDeviceCA() still accepts the machine's old identity")
	}
	owner, _ := testIdentity(t)
	if _, err := machine.adopt(t, owner); err != nil {
		t.Errorf("AdoptDevice() with the new identity = %v", err)
	}

	// The owner stays when the keys are erased again.
	another, keys := hsmMachine(t)
	machine.keys.keys, machine.keys.kept = keys.keys, keys.kept
	machine.identity = another
	created = machine.createDeviceCA(t)
	root, err = x509.ParseCertificate(created.GetCaCertificateDer())
	if err != nil || root.Subject.CommonName != another.TrustDomain {
		t.Errorf("the root of the adopted machine's new identity is %v, %v", root, err)
	}
	if got := ownerOf(t, machine.setup); got != owner.SPIFFEID {
		t.Errorf("the owner is %q, want %q", got, owner.SPIFFEID)
	}
	restarted := openMachine(t, another, machine.keys, NewTrustServerForSetup(machine.server.config))
	if got := ownerOf(t, restarted.setup); got != owner.SPIFFEID {
		t.Errorf("the owner after a restart is %q, want %q", got, owner.SPIFFEID)
	}
	if state := restarted.createDeviceCA(t).GetAdoptionState(); state != pb.AdoptionState_ADOPTION_STATE_ADOPTED {
		t.Errorf("the state after a restart is %v", state)
	}
}

func TestCreateDeviceCAAnswersCallsAtTheSameTime(t *testing.T) {
	local, localPrivate := testIdentity(t)
	manager := newSoftwareKeyManager(t, localPrivate)
	manager.delay = 100 * time.Millisecond
	server := setupServer(t, manager)
	setup := callerContext(&net.UnixAddr{Net: "unix"})
	responses := make([]*pb.CreateDeviceCAResponse, 8)
	var calls sync.WaitGroup
	for i := range responses {
		calls.Go(func() {
			response, err := server.CreateDeviceCA(setup, deviceCARequest(local))
			if err != nil {
				t.Errorf("CreateDeviceCA() at the same time = %v", err)
			}
			responses[i] = response
		})
	}
	calls.Wait()
	for _, response := range responses[1:] {
		if !proto.Equal(response, responses[0]) {
			t.Error("two calls at the same time got different answers")
		}
	}
}

func TestCreateDeviceCAUsesArmorysNewIssuingKey(t *testing.T) {
	local, localPrivate := testIdentity(t)
	manager := newSoftwareKeyManager(t, localPrivate)
	server := setupServer(t, manager)
	setup := callerContext(&net.UnixAddr{Net: "unix"})
	first, err := server.CreateDeviceCA(setup, deviceCARequest(local))
	if err != nil {
		t.Fatal(err)
	}
	manager.keys[armory.RoleDeviceIssuingCA] = newSoftwareKeyManager(t, localPrivate).keys[armory.RoleDeviceIssuingCA]
	delete(manager.kept, armory.RoleDeviceIssuingCA)

	second, err := server.CreateDeviceCA(setup, deviceCARequest(local))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.GetCaCertificateDer(), second.GetCaCertificateDer()) {
		t.Error("the root certificate changed")
	}
	issuing, err := x509.ParseCertificate(second.GetIssuingCaCertificateDer())
	if err != nil {
		t.Fatal(err)
	}
	if !samePublicKey(issuing.PublicKey, manager.keys[armory.RoleDeviceIssuingCA].Public()) {
		t.Error("the issuing CA certificate is for the old key")
	}
	device, err := x509.ParseCertificate(second.GetDeviceCertificateDer())
	if err != nil {
		t.Fatal(err)
	}
	if err := device.CheckSignatureFrom(issuing); err != nil {
		t.Errorf("the device certificate is not from the new issuing CA: %v", err)
	}
}

func TestNewServiceRefusesLifetimesInTheWrongOrder(t *testing.T) {
	local, _ := testIdentity(t)
	for name, lifetimes := range map[string]CertificateLifetimes{
		"issuing CA longer than the root":       {RootCA: 2 * time.Hour, IssuingCA: 3 * time.Hour, Device: time.Minute},
		"device certificate longer than its CA": {RootCA: 20 * time.Hour, IssuingCA: 2 * time.Hour, Device: 3 * time.Hour},
	} {
		if _, err := NewService(ServiceConfig{
			Identity:                    local,
			Store:                       NewMemoryStore(),
			MaximumGrantLifetime:        time.Minute,
			MaximumCertificateLifetimes: lifetimes,
		}); err == nil {
			t.Errorf("NewService() accepted the lifetimes: %s", name)
		}
	}
}

func TestIssueLocalMTLSCertificateRefusesForeignNames(t *testing.T) {
	local, localPrivate := testIdentity(t)
	manager := newSoftwareKeyManager(t, localPrivate)
	clock := &movingClock{now: testNow}
	good, err := openAt(t, local, manager, clock, 1, testLifetimes).CreateDeviceCA(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	issuing, err := x509.ParseCertificate(good.IssuingCA)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*x509.Certificate){
		"unchanged":            nil,
		"another common name":  func(c *x509.Certificate) { c.Subject.CommonName = "someone else" },
		"an organization":      func(c *x509.Certificate) { c.Subject.Organization = []string{"Sovereignite"} },
		"a DNS name":           func(c *x509.Certificate) { c.DNSNames = []string{"example.org"} },
		"an email address":     func(c *x509.Certificate) { c.EmailAddresses = []string{"a@example.org"} },
		"an IP address":        func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.IPv6loopback} },
		"another kind of name": func(c *x509.Certificate) { c.ExtraExtensions = []pkix.Extension{registeredIDName(t, local)} },
		"an extension of its own": func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 9}, Value: []byte{5, 0}}}
		},
	} {
		// The answer has to carry the serial of the request.
		answering := &leafAnswering{softwareKeyManager: manager, change: change, parent: issuing}
		service := openAt(t, local, answering, clock, 1, testLifetimes)
		if _, err := service.InitializeLocalCA(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := service.InitializeIssuingCA(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := service.IssueLocalMTLSCertificate(t.Context()); (err == nil) != (change == nil) {
			t.Errorf("a machine certificate with %s: error = %v", name, err)
		}
	}
}

// registeredIDName is a subject alternative name with the machine's SPIFFE ID
// and a name of a kind crypto/x509 does not report.
func registeredIDName(t *testing.T, identity DeviceIdentity) pkix.Extension {
	t.Helper()
	value, err := asn1.Marshal([]asn1.RawValue{
		{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(identity.SPIFFEID)},
		{Class: asn1.ClassContextSpecific, Tag: 8, Bytes: []byte{42, 3}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: value}
}

// leafAnswering signs a changed machine certificate.
type leafAnswering struct {
	*softwareKeyManager

	change func(*x509.Certificate)
	parent *x509.Certificate
}

func (m *leafAnswering) IssueCertificate(
	ctx context.Context,
	request armory.CertificateRequest,
) ([]byte, error) {
	if request.Profile != armory.ProfileMTLSLeaf {
		return m.softwareKeyManager.IssueCertificate(ctx, request)
	}
	template := *request.Template
	if m.change != nil {
		m.change(&template)
	}
	return x509.CreateCertificate(
		rand.Reader,
		&template,
		m.parent,
		request.SubjectPublicKey,
		m.keys[armory.RoleDeviceIssuingCA],
	)
}
