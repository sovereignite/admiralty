// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package admiralty

import (
	"bytes"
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
	"net"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/sovereignite/armory"
	pb "github.com/sovereignite/signal/v1"
)

// meshRequest is what the cluster sends for the key of its mesh CA. It asks for
// names, which nobody may take over.
func meshRequest(t *testing.T, key crypto.Signer) []byte {
	t.Helper()
	encoded, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "another machine", Organization: []string{"Somebody"}},
		DNSNames: []string{"example.com"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func ecdsaKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func parse(t *testing.T, encoded []byte) *x509.Certificate {
	t.Helper()
	certificate, err := x509.ParseCertificate(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

// issueMesh calls IssueMeshCA over the Unix socket, as drydock does.
func (m *networkMachine) issueMesh(t *testing.T, key crypto.Signer) (mesh, root *x509.Certificate) {
	t.Helper()
	answer, err := m.setup.IssueMeshCA(
		t.Context(),
		&pb.IssueMeshCARequest{CertificateRequestDer: meshRequest(t, key)},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(answer.GetCertificateChainDer()) != 2 {
		t.Fatalf("the chain has %d certificates", len(answer.GetCertificateChainDer()))
	}
	return parse(t, answer.GetCertificateChainDer()[0]), parse(t, answer.GetCertificateChainDer()[1])
}

func (m *softwareKeyManager) signatures() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.requests)
}

func TestIssueMeshCA(t *testing.T) {
	machine := newNetworkMachine(t)
	created := machine.createDeviceCA(t)
	key := ecdsaKey(t, elliptic.P384())
	mesh, root := machine.issueMesh(t, key)

	if !bytes.Equal(root.Raw, created.GetCaCertificateDer()) {
		t.Error("the second certificate is not the device root CA's")
	}
	if want := (pkix.Name{
		CommonName:         machine.identity.TrustDomain,
		Organization:       []string{"Sovereignite"},
		OrganizationalUnit: []string{"mesh-ca"},
	}).String(); mesh.Subject.String() != want {
		t.Errorf("the subject is %s, want %s", mesh.Subject, want)
	}
	if !key.PublicKey.Equal(mesh.PublicKey) ||
		!mesh.IsCA || mesh.MaxPathLen != 0 || !mesh.MaxPathLenZero ||
		mesh.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign ||
		len(mesh.DNSNames)+len(mesh.URIs)+len(mesh.ExtKeyUsage) != 0 ||
		mesh.NotAfter.Sub(mesh.NotBefore) != testLifetimes.MeshCA {
		t.Errorf("the mesh CA certificate is %+v", mesh)
	}
	if err := mesh.CheckSignatureFrom(root); err != nil {
		t.Error(err)
	}

	// The cluster checks its services with the device root CA.
	roots, issuers := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	issuers.AddCert(mesh)
	service := signedBy(t, mesh, key, "spiffe://cluster.local/ns/a/sa/b", ecdsaKey(t, elliptic.P256()).Public())
	if _, err := service.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: issuers,
		CurrentTime:   time.Now(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Errorf("a certificate of the mesh: %v", err)
	}

	signed := machine.keys.signatures()
	if again, _ := machine.issueMesh(t, key); !again.Equal(mesh) {
		t.Error("the same key got another certificate")
	}
	if machine.keys.signatures() != signed {
		t.Error("armory was asked although the certificate is not due")
	}
	other := ecdsaKey(t, elliptic.P384())
	if second, _ := machine.issueMesh(t, other); !other.PublicKey.Equal(second.PublicKey) {
		t.Error("a new key did not get a certificate of its own")
	}
	if third, _ := machine.issueMesh(t, key); third.Equal(mesh) || !key.PublicKey.Equal(third.PublicKey) {
		t.Error("admiralty keeps more than the certificate of the last key")
	}
}

// signedBy is a certificate as the mesh gives it to a service of the cluster, with
// any name.
func signedBy(
	t *testing.T,
	parent *x509.Certificate,
	key crypto.Signer,
	name string,
	publicKey crypto.PublicKey,
) *x509.Certificate {
	t.Helper()
	uri, err := url.Parse(name)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber:          big.NewInt(5),
		NotBefore:             parent.NotBefore,
		NotAfter:              parent.NotAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		URIs:                  []*url.URL{uri},
	}, parent, publicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return parse(t, encoded)
}

// The mesh CA is below the machine's root CA, but whoever has its key must not be
// able to speak for the owner or for an application.
func TestTheNetworkRefusesCertificatesOfTheMesh(t *testing.T) {
	machine := newNetworkMachine(t)
	machine.createDeviceCA(t)
	meshKey := ecdsaKey(t, elliptic.P384())
	mesh, root := machine.issueMesh(t, meshKey)
	owner, ownerKey := testIdentity(t)
	application, applicationKey := testIdentity(t)

	refused := func(when string) {
		t.Helper()
		for name, certificate := range map[string]tls.Certificate{
			"the owner's name and another key": {
				Certificate: [][]byte{signedBy(t, mesh, meshKey, owner.SPIFFEID, applicationKey.Public()).Raw, mesh.Raw, root.Raw},
				PrivateKey:  applicationKey,
			},
			"the owner's name and key": {
				Certificate: [][]byte{signedBy(t, mesh, meshKey, owner.SPIFFEID, ownerKey.Public()).Raw, mesh.Raw, root.Raw},
				PrivateKey:  ownerKey,
			},
			"an application's name and key": {
				Certificate: [][]byte{signedBy(t, mesh, meshKey, application.SPIFFEID, applicationKey.Public()).Raw, mesh.Raw},
				PrivateKey:  applicationKey,
			},
			"a service's name": {
				Certificate: [][]byte{
					signedBy(t, mesh, meshKey, "spiffe://cluster.local/ns/a/sa/b", applicationKey.Public()).Raw,
					mesh.Raw,
				},
				PrivateKey: applicationKey,
			},
			"the mesh CA itself": {
				Certificate: [][]byte{mesh.Raw, root.Raw},
				PrivateKey:  meshKey,
			},
		} {
			_, err := machine.adopt(t, machine.dialWith(t, certificate))
			if status.Code(err) != codes.Unavailable || !strings.Contains(err.Error(), "bad certificate") {
				t.Errorf("a certificate of the mesh with %s %s: %v, want no connection", name, when, err)
			}
		}
	}
	refused("before the adoption")
	if got := ownerOf(t, machine.setup); got != "" {
		t.Fatalf("the owner is %q", got)
	}
	if _, err := machine.adopt(t, machine.dial(t, owner, ownerKey)); err != nil {
		t.Fatal(err)
	}
	refused("after the adoption")
}

func TestIssueMeshCAAfterARestart(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "admiralty")
	identity, keys := hsmMachine(t)
	start := func() *networkMachine {
		config := setupConfig(keys)
		config.Store = fileStore(t, folder)
		return openMachine(t, identity, keys, NewTrustServerForSetup(config))
	}
	key := ecdsaKey(t, elliptic.P384())
	request := &pb.IssueMeshCARequest{CertificateRequestDer: meshRequest(t, key)}

	machine := start()
	if _, err := machine.setup.IssueMeshCA(t.Context(), request); status.Code(err) != codes.FailedPrecondition ||
		!strings.Contains(err.Error(), ErrNoDeviceCA.Error()) {
		t.Errorf("IssueMeshCA() before CreateDeviceCA() = %v", err)
	}
	machine.createDeviceCA(t)
	mesh, _ := machine.issueMesh(t, key)

	keys.issueErr = pb.NewError(codes.FailedPrecondition, "locked", &pb.ErrorDetail{
		Reason: pb.ErrorReason_ERROR_REASON_KEY_HARDWARE_LOCKED,
	})
	locked := start()
	if again, _ := locked.issueMesh(t, key); !again.Equal(mesh) {
		t.Error("the same key got another certificate after a restart")
	}
	for _, when := range []string{"a call that needs no armory", "a restart"} {
		if when == "a restart" {
			locked = start()
		}
		_, err := locked.setup.IssueMeshCA(t.Context(), &pb.IssueMeshCARequest{
			CertificateRequestDer: meshRequest(t, ecdsaKey(t, elliptic.P384())),
		})
		if status.Code(err) != codes.FailedPrecondition ||
			pb.ErrorDetailOf(err).GetReason() != pb.ErrorReason_ERROR_REASON_KEY_HARDWARE_LOCKED {
			t.Errorf("IssueMeshCA() with a new key after %s, while armory is locked = %v", when, err)
		}
	}
	keys.issueErr = nil
	if second, _ := start().issueMesh(t, ecdsaKey(t, elliptic.P384())); second.Equal(mesh) {
		t.Error("a new key got the certificate of the old one")
	}
}

func TestIssueMeshCARefusesOtherCallers(t *testing.T) {
	local, keys := hsmMachine(t)
	server := setupServer(t, keys)
	setup := callerContext(&net.UnixAddr{Net: "unix"})
	if _, err := server.CreateDeviceCA(setup, deviceCARequest(local)); err != nil {
		t.Fatal(err)
	}
	restarted := NewTrustServerForSetup(server.config)
	signed := keys.signatures()
	request := &pb.IssueMeshCARequest{CertificateRequestDer: meshRequest(t, ecdsaKey(t, elliptic.P384()))}
	for name, ctx := range map[string]context.Context{
		"over TCP":         callerContext(&net.TCPAddr{IP: net.IPv6loopback, Port: 1}),
		"without a caller": t.Context(),
	} {
		for when, server := range map[string]*TrustServer{"": server, " after a restart": restarted} {
			if answer, err := server.IssueMeshCA(ctx, request); status.Code(err) != codes.PermissionDenied {
				t.Errorf("IssueMeshCA() %s%s = %v, %v", name, when, answer, err)
			}
		}
	}
	if keys.signatures() != signed {
		t.Error("armory was asked for a refused caller")
	}
}

func TestIssueMeshCARefusesOtherRequests(t *testing.T) {
	machine := newNetworkMachine(t)
	machine.createDeviceCA(t)
	signed := machine.keys.signatures()
	before, err := machine.server.config.Store.Load()
	if err != nil {
		t.Fatal(err)
	}
	good := meshRequest(t, ecdsaKey(t, elliptic.P384()))
	_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	forged := slices.Clone(good)
	// The last byte belongs to the signature.
	forged[len(forged)-1] ^= 1
	for name, request := range map[string][]byte{
		"nothing":                 nil,
		"no request":              []byte("request"),
		"more than a request":     append(slices.Clone(good), 0),
		"another key's signature": forged,
		"a P-256 key":             meshRequest(t, ecdsaKey(t, elliptic.P256())),
		"a P-521 key":             meshRequest(t, ecdsaKey(t, elliptic.P521())),
		"an Ed25519 key":          meshRequest(t, ed25519Key),
	} {
		answer, err := machine.setup.IssueMeshCA(t.Context(), &pb.IssueMeshCARequest{CertificateRequestDer: request})
		if status.Code(err) != codes.InvalidArgument {
			t.Errorf("IssueMeshCA() with %s = %v, %v, want InvalidArgument", name, answer, err)
		}
	}
	after, err := machine.server.config.Store.Load()
	if err != nil || after.Revision != before.Revision || machine.keys.signatures() != signed {
		t.Errorf("a refused request changed the record or asked armory: %v", err)
	}
}

// meshAnswering changes what armory is asked for, or who signs it.
type meshAnswering struct {
	*softwareKeyManager
	change func(*x509.Certificate)
	signer crypto.Signer
	key    crypto.PublicKey
}

func (m *meshAnswering) IssueCertificate(
	ctx context.Context,
	request armory.CertificateRequest,
) ([]byte, error) {
	if request.Profile != armory.ProfileMeshCA {
		return m.softwareKeyManager.IssueCertificate(ctx, request)
	}
	template := *request.Template
	if m.change != nil {
		m.change(&template)
	}
	signer, key := m.signer, m.key
	if signer == nil {
		signer = m.keys[armory.RoleDeviceRootCA]
	}
	if key == nil {
		key = request.SubjectPublicKey
	}
	parent := *request.Parent
	parent.PublicKey = signer.Public()
	return x509.CreateCertificate(rand.Reader, &template, &parent, key, signer)
}

func TestIssueMeshCARefusesAnotherAnswerOfArmory(t *testing.T) {
	for name, answering := range map[string]*meshAnswering{
		"":                  {},
		"another key":       {key: ecdsaKey(t, elliptic.P384()).Public()},
		"another signer":    {signer: ecdsaKey(t, elliptic.P521())},
		"another serial":    {change: func(c *x509.Certificate) { c.SerialNumber = big.NewInt(1) }},
		"an earlier start":  {change: func(c *x509.Certificate) { c.NotBefore = c.NotBefore.Add(-time.Hour) }},
		"a later end":       {change: func(c *x509.Certificate) { c.NotAfter = c.NotAfter.Add(time.Hour) }},
		"a CA below it":     {change: func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = 1, false }},
		"another subject":   {change: func(c *x509.Certificate) { c.Subject.OrganizationalUnit = nil }},
		"another name":      {change: func(c *x509.Certificate) { c.DNSNames = []string{"example.com"} }},
		"another key usage": {change: func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageDigitalSignature }},
		"no CA": {change: func(c *x509.Certificate) {
			c.IsCA, c.MaxPathLen, c.MaxPathLenZero = false, 0, false
		}},
	} {
		local, keys := hsmMachine(t)
		answering.softwareKeyManager = keys
		server := setupServer(t, answering)
		setup := callerContext(&net.UnixAddr{Net: "unix"})
		if _, err := server.CreateDeviceCA(setup, deviceCARequest(local)); err != nil {
			t.Fatal(err)
		}
		answer, err := server.IssueMeshCA(setup, &pb.IssueMeshCARequest{
			CertificateRequestDer: meshRequest(t, ecdsaKey(t, elliptic.P384())),
		})
		if (err == nil) != (name == "") {
			t.Errorf("IssueMeshCA() after an answer with %s = %v, %v", name, answer, err)
		}
		record, loadErr := server.config.Store.Load()
		if loadErr != nil || (len(record.MeshCACertificate) != 0) != (name == "") || len(record.PendingCertificates) != 0 {
			t.Errorf("the record after an answer with %s is wrong: %v", name, loadErr)
		}
	}
}

func TestAYearOfTheMeshCA(t *testing.T) {
	machine := newRenewingMachine(t)
	if _, err := machine.service.IssueMeshCA(t.Context(), meshRequest(t, ecdsaKey(t, elliptic.P384()))); !errors.Is(err, ErrNoDeviceCA) {
		t.Errorf("IssueMeshCA() before the root = %v", err)
	}
	request := meshRequest(t, ecdsaKey(t, elliptic.P384()))
	var last *x509.Certificate
	var renewed []int
	for today := range 366 {
		machine.clock.now = testNow.Add(time.Duration(today) * day)
		root := machine.create(t).root
		chain, err := machine.service.IssueMeshCA(t.Context(), request)
		if err != nil {
			t.Fatalf("day %d: %v", today, err)
		}
		mesh := parse(t, chain[0])
		if !bytes.Equal(chain[1], root.Raw) {
			t.Fatalf("day %d has another root", today)
		}
		if err := mesh.CheckSignatureFrom(root); err != nil ||
			mesh.NotAfter.After(root.NotAfter) ||
			!mesh.NotAfter.After(machine.clock.now.Add(29*day)) {
			t.Fatalf("day %d: the certificate until %s: %v", today, mesh.NotAfter, err)
		}
		if last != nil && !last.Equal(mesh) {
			renewed = append(renewed, today)
			if !samePublicKey(last.PublicKey, mesh.PublicKey) {
				t.Fatalf("day %d has another key", today)
			}
		}
		last = mesh
	}
	if !slices.Equal(renewed, []int{60, 120, 180, 240, 300, 360}) {
		t.Errorf("the mesh CA was renewed on the days %v", renewed)
	}
	snapshot, err := machine.service.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.AppliedGrants) > 4 || len(snapshot.BurnedSerials) != 0 {
		t.Errorf("the record grew: %d grants, %d burned", len(snapshot.AppliedGrants), len(snapshot.BurnedSerials))
	}
}

// The root is renewed by CreateDeviceCA, which nobody has called for too long here.
func TestTheMeshCADoesNotOutliveTheRoot(t *testing.T) {
	machine := newRenewingMachine(t)
	machine.create(t)
	request := meshRequest(t, ecdsaKey(t, elliptic.P384()))
	machine.clock.now = testNow.Add(276 * day)
	signed := machine.keys.signatures()
	if _, err := machine.service.IssueMeshCA(t.Context(), request); err == nil ||
		!strings.Contains(err.Error(), "would outlive its issuer") {
		t.Errorf("IssueMeshCA() 89 days before the root ends = %v", err)
	}
	if machine.keys.signatures() != signed {
		t.Error("armory was asked for a certificate that outlives the root")
	}
	machine.create(t)
	if _, err := machine.service.IssueMeshCA(t.Context(), request); err != nil {
		t.Errorf("IssueMeshCA() after the root was renewed = %v", err)
	}
}

func TestTheRecordRefusesAnotherMeshCA(t *testing.T) {
	machine := newNetworkMachine(t)
	machine.createDeviceCA(t)
	machine.issueMesh(t, ecdsaKey(t, elliptic.P384()))
	good, err := machine.server.config.Store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := validateSnapshot(good); err != nil {
		t.Fatal(err)
	}
	other := newNetworkMachine(t)
	other.createDeviceCA(t)
	foreign, _ := other.issueMesh(t, ecdsaKey(t, elliptic.P384()))
	empty := emptySnapshot()
	empty.MeshCACertificate = good.MeshCACertificate
	withoutRoot := cloneSnapshot(good)
	withoutRoot.ActiveCACertificate, withoutRoot.ActiveCAID, withoutRoot.IssuingCACertificate = nil, "", nil
	clear(withoutRoot.Bundles)
	clear(withoutRoot.Certificates)
	for name, change := range map[string]Snapshot{
		"an empty record":   empty,
		"no root":           withoutRoot,
		"another machine's": withMesh(good, foreign.Raw),
		"the root itself":   withMesh(good, good.ActiveCACertificate),
		"no certificate":    withMesh(good, []byte("mesh")),
	} {
		if err := validateSnapshot(change); err == nil {
			t.Errorf("a record with the mesh CA of %s is accepted", name)
		}
	}
	// A copy does not change the record it was made from.
	clone := cloneSnapshot(good)
	clone.MeshCACertificate[0] ^= 1
	if validateSnapshot(good) != nil {
		t.Error("a copy of the record shares the mesh CA certificate")
	}
}

func withMesh(snapshot Snapshot, certificate []byte) Snapshot {
	snapshot = cloneSnapshot(snapshot)
	snapshot.MeshCACertificate = certificate
	return snapshot
}
