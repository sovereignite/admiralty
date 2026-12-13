// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package admiralty

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/sovereignite/armory"
	"github.com/sovereignite/hull"
)

var testNow = time.Date(2026, 7, 28, 12, 0, 0, 0, time.UTC)

// testLifetimes differ, so that a mix-up of two of them fails a test.
var testLifetimes = CertificateLifetimes{
	RootCA:    400 * time.Hour,
	IssuingCA: 96 * time.Hour,
	Device:    24 * time.Hour,
}

type fixedClock struct {
	now time.Time
}

func (c fixedClock) Now() time.Time {
	return c.now
}

func testIdentity(t *testing.T) (DeviceIdentity, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	libp2pPublic, err := libp2pcrypto.UnmarshalEd25519PublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return identityOf(t, libp2pPublic), private
}

func identityOf(t *testing.T, public libp2pcrypto.PubKey) DeviceIdentity {
	t.Helper()
	derived, err := hull.DerivePublicIdentity(
		0x81000011,
		public,
	)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := DeriveDeviceIdentity(
		derived.Name,
		derived.PeerID.String(),
	)
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

// hsmMachine has keys of the same types as a machine with an HSM.
func hsmMachine(t *testing.T) (DeviceIdentity, *softwareKeyManager) {
	t.Helper()
	_, private := testIdentity(t)
	manager := newSoftwareKeyManager(t, private)
	for role, curve := range map[armory.Role]elliptic.Curve{
		armory.RoleDeviceRootCA:       elliptic.P521(),
		armory.RoleDeviceIssuingCA:    elliptic.P384(),
		armory.RoleDeviceIPNSIdentity: elliptic.P256(),
	} {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		manager.keys[role] = key
	}
	public, err := libp2pcrypto.ECDSAPublicKeyFromPubKey(
		manager.keys[armory.RoleDeviceIPNSIdentity].(*ecdsa.PrivateKey).PublicKey,
	)
	if err != nil {
		t.Fatal(err)
	}
	return identityOf(t, public), manager
}

func testTLSState(
	t *testing.T,
	identity DeviceIdentity,
	subjectPrivate ed25519.PrivateKey,
) tls.ConnectionState {
	t.Helper()
	caPublic, caPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test adoption root"},
		NotBefore:             testNow.Add(-time.Hour),
		NotAfter:              testNow.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(
		rand.Reader,
		caTemplate,
		caTemplate,
		caPublic,
		caPrivate,
	)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	spiffeURI, err := url.Parse(identity.SPIFFEID)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: identity.SPIFFEID},
		NotBefore:             testNow.Add(-time.Minute),
		NotAfter:              testNow.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		URIs:                  []*url.URL{spiffeURI},
	}
	leafDER, err := x509.CreateCertificate(
		rand.Reader,
		leafTemplate,
		ca,
		subjectPrivate.Public(),
		caPrivate,
	)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	return tls.ConnectionState{
		Version:           tls.VersionTLS13,
		HandshakeComplete: true,
		PeerCertificates:  []*x509.Certificate{leaf, ca},
		VerifiedChains:    [][]*x509.Certificate{{leaf, ca}},
	}
}

type testBuilder struct {
	mu    sync.Mutex
	views []PublicStateView
	err   error
}

func (b *testBuilder) Build(
	_ context.Context,
	view PublicStateView,
) ([]PublicDocument, error) {
	b.mu.Lock()
	b.views = append(b.views, view)
	err := b.err
	b.mu.Unlock()
	if err != nil {
		return nil, err
	}
	document, buildErr := NewPublicDocument(
		PathDeviceDocument,
		mediaTypeJSON,
		[]byte(`{"schema_version":1,"public":true}`),
	)
	if buildErr != nil {
		return nil, buildErr
	}
	documents := []PublicDocument{document}
	if len(view.Revocations) == 0 {
		return documents, nil
	}
	crlPath, err := CRLPath(view.Revocations[0].RevokedAt.UTC())
	if err != nil {
		return nil, err
	}
	crl, err := NewPublicDocument(
		crlPath,
		mediaTypeCRL,
		[]byte{0x30, 0x00},
	)
	if err != nil {
		return nil, err
	}
	documents = append(documents, crl)
	for _, revocation := range view.Revocations {
		path, err := OCSPPath(revocation.StatusID)
		if err != nil {
			return nil, err
		}
		response, err := NewPublicDocument(
			path,
			mediaTypeOCSP,
			[]byte{0x30, 0x00},
		)
		if err != nil {
			return nil, err
		}
		documents = append(documents, response)
	}
	return documents, nil
}

type testPublisher struct {
	mu           sync.Mutex
	publications []Publication
	nextSequence uint64
	rootCID      string
	err          error
}

func (p *testPublisher) Publish(
	_ context.Context,
	publication Publication,
) (PublicationReceipt, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.publications = append(p.publications, publication.Clone())
	if p.err != nil {
		return PublicationReceipt{}, p.err
	}
	p.nextSequence++
	return PublicationReceipt{
		PublicationID: publication.ID,
		Digest:        publication.Digest,
		IPNSName:      publication.IPNSName,
		RootCID:       p.rootCID,
		IPNSSequence:  p.nextSequence,
	}, nil
}

// softwareKeyManager answers like armory, with keys in memory: it applies
// armory's certificate policy, and keeps what the device root CA signed and
// returns it from then on. Its errors have the codes of armory's server. Unlike
// armory it also signs the federation
// cross-certificate, for the tests of Federate.
type softwareKeyManager struct {
	keys          map[armory.Role]crypto.Signer
	kept          map[armory.Role][]byte
	delay         time.Duration
	clock         Clock
	requests      []armory.CertificateRequest
	signed        map[armory.Role]int
	issueErr      error
	customRole    armory.Role
	customPurpose armory.KeyPurpose
	mu            sync.Mutex
}

func newSoftwareKeyManager(
	t *testing.T,
	devicePrivate ed25519.PrivateKey,
) *softwareKeyManager {
	t.Helper()
	manager := &softwareKeyManager{
		keys: map[armory.Role]crypto.Signer{
			armory.RoleDeviceIPNSIdentity: devicePrivate,
		},
		kept:   make(map[armory.Role][]byte),
		clock:  fixedClock{now: testNow},
		signed: make(map[armory.Role]int),
	}
	for _, role := range []armory.Role{
		armory.RoleDeviceRootCA,
		armory.RoleDeviceIssuingCA,
		armory.RoleIstioCA,
	} {
		_, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		manager.keys[role] = private
	}
	return manager
}

func (m *softwareKeyManager) Metadata(
	_ context.Context,
	role armory.Role,
) (armory.KeyMetadata, error) {
	private, exists := m.keys[role]
	if !exists {
		return armory.KeyMetadata{}, errors.New("unknown role")
	}
	purpose := armory.PurposeCertificateAuthority
	if role == armory.RoleDeviceIPNSIdentity {
		purpose = armory.PurposeDeviceIPNSIdentity
	}
	if role == m.customRole {
		purpose = m.customPurpose
	}
	der, err := x509.MarshalPKIXPublicKey(private.Public())
	if err != nil {
		return armory.KeyMetadata{}, err
	}
	return armory.KeyMetadata{
		Role:         role,
		Purpose:      purpose,
		PublicKeyDER: der,
	}, nil
}

func (m *softwareKeyManager) SignHandshake(_ context.Context, transcriptHash []byte) ([]byte, error) {
	return crypto.SignMessage(
		m.keys[armory.RoleDeviceIPNSIdentity],
		rand.Reader,
		slices.Concat([]byte(strings.Repeat(" ", 64)+"TLS 1.3, server CertificateVerify\x00"), transcriptHash),
		handshakeHash(m.keys[armory.RoleDeviceIPNSIdentity]),
	)
}

// handshakeHash is SHA-256 for the P-256 key of a real machine. Ed25519 signs
// the message itself.
func handshakeHash(key crypto.Signer) crypto.Hash {
	if _, ok := key.(ed25519.PrivateKey); ok {
		return 0
	}
	return crypto.SHA256
}

func (m *softwareKeyManager) certificate(_ context.Context, role armory.Role) ([]byte, error) {
	if len(m.kept[role]) == 0 {
		return nil, armory.ErrNoCertificate
	}
	return m.kept[role], nil
}

func (m *softwareKeyManager) IssueCertificate(
	ctx context.Context,
	request armory.CertificateRequest,
) ([]byte, error) {
	time.Sleep(m.delay)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests = append(m.requests, request)
	if m.issueErr != nil {
		return nil, m.issueErr
	}
	if request.Profile != profileCrossCertificate {
		policy := armory.DeviceCertificatePolicy(m.Metadata, m.certificate)
		if err := policy.AuthorizeCertificate(ctx, request); err != nil {
			return nil, status.Error(codes.PermissionDenied, err.Error())
		}
	}
	var subject armory.Role
	switch request.Profile {
	case armory.ProfileDeviceCA, armory.ProfileDeviceCARenewal:
		subject = armory.RoleDeviceRootCA
	case armory.ProfileSubordinateCA, armory.ProfileSubordinateCARenewal:
		subject = armory.RoleDeviceIssuingCA
	}
	kept := m.kept[subject]
	switch request.Profile {
	case armory.ProfileDeviceCARenewal, armory.ProfileSubordinateCARenewal:
		if len(kept) == 0 {
			return nil, status.Error(codes.FailedPrecondition, armory.ErrNoCertificate.Error())
		}
		certificate, err := x509.ParseCertificate(kept)
		if err != nil {
			return nil, err
		}
		if certificate.NotAfter.Sub(m.clock.Now()) > certificate.NotAfter.Sub(certificate.NotBefore)/3 {
			return nil, status.Error(codes.FailedPrecondition, armory.ErrRenewalNotDue.Error())
		}
		if !request.Template.NotAfter.After(certificate.NotAfter) {
			return nil, status.Error(codes.PermissionDenied, armory.ErrCertificateDenied.Error())
		}
	default:
		if len(kept) != 0 {
			return kept, nil
		}
	}
	m.signed[request.Role]++
	encoded, err := x509.CreateCertificate(
		rand.Reader,
		request.Template,
		request.Parent,
		request.SubjectPublicKey,
		m.keys[request.Role],
	)
	if err == nil && subject != "" {
		m.kept[subject] = encoded
	}
	return encoded, err
}

func newTestService(
	t *testing.T,
	identity DeviceIdentity,
	manager CertificateKeyManager,
	policy AuthorizationPolicy,
	material FederationMaterialProvider,
) (*Service, *MemoryStore, *testBuilder, *testPublisher) {
	t.Helper()
	store := NewMemoryStore()
	service, builder, publisher := newTestServiceOnStore(
		t,
		identity,
		store,
		manager,
		policy,
		material,
	)
	return service, store, builder, publisher
}

func newTestServiceOnStore(
	t *testing.T,
	identity DeviceIdentity,
	store Store,
	manager CertificateKeyManager,
	policy AuthorizationPolicy,
	material FederationMaterialProvider,
) (*Service, *testBuilder, *testPublisher) {
	t.Helper()
	builder := &testBuilder{}
	publisher := &testPublisher{rootCID: identity.CanonicalIPNS}
	service, err := NewService(ServiceConfig{
		Identity:                        identity,
		Store:                           store,
		KeyManager:                      manager,
		Policy:                          policy,
		FederationMaterial:              material,
		PublicSnapshotBuilder:           builder,
		Publisher:                       publisher,
		Clock:                           fixedClock{now: testNow},
		MaximumGrantLifetime:            time.Hour,
		MaximumCertificateLifetimes:     testLifetimes,
		MaximumCrossCertificateLifetime: 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Open(context.Background()); err != nil {
		t.Fatal(err)
	}
	return service, builder, publisher
}

func grantFor(
	intent AuthorizationIntent,
	id string,
) AuthorizationGrant {
	return AuthorizationGrant{
		GrantID:              id,
		ExpectedRevision:     intent.CurrentRevision,
		ExpiresAt:            testNow.Add(30 * time.Minute),
		CertificateNotBefore: testNow.Add(-time.Minute),
		CertificateNotAfter:  testNow.Add(12 * time.Hour),
	}
}
