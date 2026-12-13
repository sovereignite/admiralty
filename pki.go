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
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"time"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"google.golang.org/grpc/status"

	"github.com/sovereignite/armory"
)

const (
	profileCrossCertificate = "sovereignite-federation-cross-certificate-v1"
	// profileMeshCA is the name in signal's IssueCertificateRequest.
	profileMeshCA = "sovereignite-mesh-ca-v1"
)

// CertificateKeyManager is the narrow certificate boundary to the keys in the
// TPM or HSM. The Trust service never receives a crypto.Signer or private-key
// bytes.
type CertificateKeyManager interface {
	Metadata(context.Context, armory.Role) (armory.KeyMetadata, error)
	IssueCertificate(context.Context, armory.CertificateRequest) ([]byte, error)
	// SignHandshake signs the handshake of a TLS 1.3 server with the machine's
	// identity key.
	SignHandshake(ctx context.Context, transcriptHash []byte) ([]byte, error)
}

// FederationMaterial contains verified public remote CA input supplied by the
// unresolved authority-approved exchange. It contains no trust direction;
// direction remains an explicit policy grant and durable edge.
type FederationMaterial struct {
	RemoteCACertificateDER []byte
	SourceGeneration       uint64
}

// FederationMaterialProvider supplies remote public CA input without adding a
// public RPC or inferring discovery data as authorization.
type FederationMaterialProvider interface {
	Fetch(
		context.Context,
		DeviceIdentity,
		string,
		VerifiedMTLSPeer,
	) (FederationMaterial, error)
}

// FederationMaterialProviderFunc adapts a function to the public-material
// provider seam.
type FederationMaterialProviderFunc func(
	context.Context,
	DeviceIdentity,
	string,
	VerifiedMTLSPeer,
) (FederationMaterial, error)

// Fetch implements FederationMaterialProvider.
func (f FederationMaterialProviderFunc) Fetch(
	ctx context.Context,
	local DeviceIdentity,
	remote string,
	peer VerifiedMTLSPeer,
) (FederationMaterial, error) {
	if f == nil {
		return FederationMaterial{}, errors.New(
			"federation public material provider is unavailable",
		)
	}
	return f(ctx, local, remote, peer)
}

// keyManagerError names armory, the service behind admiralty that answered with
// the error. The answer is about admiralty's own request, so its status code
// must not reach the caller of admiralty as if it were about the caller's.
type keyManagerError struct{ err error }

func (e keyManagerError) Error() string {
	var answer interface{ GRPCStatus() *status.Status }
	if errors.As(e.err, &answer) {
		return fmt.Sprintf(
			"armory: %s: %s",
			answer.GRPCStatus().Code(),
			answer.GRPCStatus().Message(),
		)
	}
	return "armory: " + e.err.Error()
}

func (e keyManagerError) Unwrap() error { return e.err }

// namedKeyManager turns every error of a key manager into a keyManagerError.
type namedKeyManager struct{ keys CertificateKeyManager }

func (m namedKeyManager) Metadata(
	ctx context.Context,
	role armory.Role,
) (armory.KeyMetadata, error) {
	metadata, err := m.keys.Metadata(ctx, role)
	if err != nil {
		return armory.KeyMetadata{}, keyManagerError{err}
	}
	return metadata, nil
}

func (m namedKeyManager) IssueCertificate(
	ctx context.Context,
	request armory.CertificateRequest,
) ([]byte, error) {
	encoded, err := m.keys.IssueCertificate(ctx, request)
	if err != nil {
		return nil, keyManagerError{err}
	}
	return encoded, nil
}

func (m namedKeyManager) SignHandshake(
	ctx context.Context,
	transcriptHash []byte,
) ([]byte, error) {
	signature, err := m.keys.SignHandshake(ctx, transcriptHash)
	if err != nil {
		return nil, keyManagerError{err}
	}
	return signature, nil
}

func rolePublicKey(
	ctx context.Context,
	manager CertificateKeyManager,
	role armory.Role,
	purpose armory.KeyPurpose,
) (crypto.PublicKey, error) {
	if isNil(manager) {
		return nil, errors.New("certificate key manager is unavailable")
	}
	metadata, err := manager.Metadata(ctx, role)
	if err != nil {
		return nil, fmt.Errorf("load the public key of %q: %w", role, err)
	}
	if metadata.Role != role ||
		metadata.Purpose != purpose ||
		len(metadata.PublicKeyDER) == 0 {
		return nil, fmt.Errorf("the key of %q has an invalid role or purpose", role)
	}
	publicKey, err := x509.ParsePKIXPublicKey(metadata.PublicKeyDER)
	if err != nil {
		return nil, fmt.Errorf("parse the public key of %q: %w", role, err)
	}
	return publicKey, nil
}

// checkIdentityKey refuses an identity that does not belong to the machine's
// identity key.
func checkIdentityKey(publicKey crypto.PublicKey, identity DeviceIdentity) error {
	var (
		key libp2pcrypto.PubKey
		err error
	)
	switch publicKey := publicKey.(type) {
	case *ecdsa.PublicKey:
		key, err = libp2pcrypto.ECDSAPublicKeyFromPubKey(*publicKey)
	case ed25519.PublicKey:
		key, err = libp2pcrypto.UnmarshalEd25519PublicKey(publicKey)
	default:
		err = fmt.Errorf("unsupported key type %T", publicKey)
	}
	if err != nil {
		return fmt.Errorf("read the machine's identity key: %w", err)
	}
	if err := ValidatePublicKeyPeerIDConsistency(key, identity.PeerID); err != nil {
		return fmt.Errorf("peer ID %s is not this machine's: %w", identity.PeerID, err)
	}
	return nil
}

// renewalDue reports whether a CA certificate has passed two thirds of its life.
// armory renews none before that.
func renewalDue(certificate *x509.Certificate, now time.Time) bool {
	return certificate.NotAfter.Sub(now) <=
		certificate.NotAfter.Sub(certificate.NotBefore)/3
}

// checkWithin refuses a certificate that would outlive the one that signs it.
func checkWithin(notAfter time.Time, issuer *x509.Certificate) error {
	if notAfter.After(issuer.NotAfter) {
		return fmt.Errorf(
			"a certificate until %s would outlive its issuer, which ends at %s",
			notAfter.UTC().Format(time.RFC3339),
			issuer.NotAfter.UTC().Format(time.RFC3339),
		)
	}
	return nil
}

// issueCA returns a certificate signed by the device root CA: the root's own
// if root is nil, otherwise that of the issuing CA below it. The key manager
// keeps the certificate of a key and returns it on every later request, so its
// serial and validity may differ from the requested ones. With renewal the key
// manager signs a new one for the same key.
func issueCA(
	ctx context.Context,
	manager CertificateKeyManager,
	identity DeviceIdentity,
	root *x509.Certificate,
	publicKey crypto.PublicKey,
	serial *big.Int,
	notBefore time.Time,
	notAfter time.Time,
	renewal bool,
) (*x509.Certificate, error) {
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   identity.TrustDomain,
			Organization: []string{"Sovereignite"},
		},
		NotBefore: notBefore,
		NotAfter:  notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature |
			x509.KeyUsageCertSign |
			x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
		PublicKey:             publicKey,
	}
	request := armory.CertificateRequest{
		Role:             armory.RoleDeviceRootCA,
		Profile:          armory.ProfileDeviceCA,
		Template:         template,
		Parent:           template,
		SubjectPublicKey: publicKey,
	}
	if renewal {
		request.Profile = armory.ProfileDeviceCARenewal
	}
	if root != nil {
		if err := checkWithin(notAfter, root); err != nil {
			return nil, err
		}
		template.Subject.OrganizationalUnit = []string{string(armory.RoleDeviceIssuingCA)}
		template.MaxPathLen = 0
		template.MaxPathLenZero = true
		request.Profile = armory.ProfileSubordinateCA
		if renewal {
			request.Profile = armory.ProfileSubordinateCARenewal
		}
		request.Parent = root
	}
	return signCA(ctx, manager, request, renewal)
}

// issueMeshCA returns a new certificate of the mesh's CA, signed by the device root
// CA. Only the key is taken from the request of the cluster.
//
// Not built yet: armory also wants the cluster's request, to check itself that its
// sender has the key. armory.CertificateRequest has no field for it, and armory does
// not have this profile, so it refuses the certificate.
func issueMeshCA(
	ctx context.Context,
	manager CertificateKeyManager,
	identity DeviceIdentity,
	root *x509.Certificate,
	request *x509.CertificateRequest,
	serial *big.Int,
	notBefore time.Time,
	notAfter time.Time,
) (*x509.Certificate, error) {
	if err := checkWithin(notAfter, root); err != nil {
		return nil, err
	}
	return signCA(ctx, manager, armory.CertificateRequest{
		Role:    armory.RoleDeviceRootCA,
		Profile: profileMeshCA,
		Template: &x509.Certificate{
			SerialNumber: serial,
			Subject: pkix.Name{
				CommonName:         identity.TrustDomain,
				Organization:       []string{"Sovereignite"},
				OrganizationalUnit: []string{"mesh-ca"},
			},
			NotBefore:             notBefore,
			NotAfter:              notAfter,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
			MaxPathLen:            0,
			MaxPathLenZero:        true,
			PublicKey:             request.PublicKey,
		},
		Parent:           root,
		SubjectPublicKey: request.PublicKey,
	}, true)
}

// parseMeshCARequest returns a PKCS #10 request whose sender has proven that it has
// the key.
func parseMeshCARequest(encoded []byte) (*x509.CertificateRequest, error) {
	request, err := x509.ParseCertificateRequest(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCertificateRequest, err)
	}
	if err := request.CheckSignature(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCertificateRequest, err)
	}
	key, ok := request.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P384() {
		return nil, fmt.Errorf("%w: the key is not a P-384 key", ErrCertificateRequest)
	}
	return request, nil
}

// signCA asks armory for the certificate of a CA and checks the answer. Unless it
// has to be a new one, it can be the one that armory keeps.
func signCA(
	ctx context.Context,
	manager CertificateKeyManager,
	request armory.CertificateRequest,
	isNew bool,
) (*x509.Certificate, error) {
	template := request.Template
	encoded, err := manager.IssueCertificate(ctx, request)
	if err != nil {
		return nil, fmt.Errorf("issue the CA certificate: %w", err)
	}
	certificate, err := x509.ParseCertificate(encoded)
	if err != nil {
		return nil, fmt.Errorf("parse the CA certificate: %w", err)
	}
	signer := request.Parent
	if signer == template {
		signer = certificate
	}
	if err := certificate.CheckSignatureFrom(signer); err != nil {
		return nil, fmt.Errorf("verify the CA certificate: %w", err)
	}
	if !certificate.BasicConstraintsValid ||
		!certificate.IsCA ||
		certificate.KeyUsage != template.KeyUsage ||
		certificate.MaxPathLen != template.MaxPathLen ||
		certificate.MaxPathLenZero != template.MaxPathLenZero ||
		!samePublicKey(certificate.PublicKey, request.SubjectPublicKey) {
		return nil, errors.New("the CA certificate does not match the request")
	}
	if err := checkNames(certificate, template); err != nil {
		return nil, fmt.Errorf("the CA certificate does not match the request: %w", err)
	}
	if isNew && (certificate.SerialNumber.Cmp(template.SerialNumber) != 0 ||
		certificate.NotBefore.Before(template.NotBefore) ||
		certificate.NotAfter.After(template.NotAfter)) {
		return nil, errors.New("the CA certificate is not the new one")
	}
	return certificate, nil
}

func issueMTLSLeaf(
	ctx context.Context,
	manager CertificateKeyManager,
	parent *x509.Certificate,
	identity DeviceIdentity,
	serial *big.Int,
	subjectPublicKey crypto.PublicKey,
	notBefore time.Time,
	notAfter time.Time,
) ([]byte, error) {
	if err := checkWithin(notAfter, parent); err != nil {
		return nil, err
	}
	spiffeURI, err := url.Parse(identity.SPIFFEID)
	if err != nil {
		return nil, fmt.Errorf("parse authorized SPIFFE ID: %w", err)
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: identity.SPIFFEID,
		},
		NotBefore: notBefore,
		NotAfter:  notAfter,
		KeyUsage:  x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageClientAuth,
			x509.ExtKeyUsageServerAuth,
		},
		BasicConstraintsValid: true,
		IsCA:                  false,
		URIs:                  []*url.URL{spiffeURI},
	}
	encoded, err := manager.IssueCertificate(ctx, armory.CertificateRequest{
		Role:             armory.RoleDeviceIssuingCA,
		Profile:          armory.ProfileMTLSLeaf,
		Template:         template,
		Parent:           parent,
		SubjectPublicKey: subjectPublicKey,
	})
	if err != nil {
		return nil, fmt.Errorf("TPM-backed mTLS certificate issuance: %w", err)
	}
	certificate, err := x509.ParseCertificate(encoded)
	if err != nil {
		return nil, fmt.Errorf("parse issued mTLS certificate: %w", err)
	}
	if err := validateIssuedMTLSCertificate(
		certificate,
		parent,
		template,
		serial,
		subjectPublicKey,
		notBefore,
		notAfter,
	); err != nil {
		return nil, err
	}
	return encoded, nil
}

func issueCrossCertificate(
	ctx context.Context,
	manager CertificateKeyManager,
	parent *x509.Certificate,
	remote *x509.Certificate,
	serial *big.Int,
	notBefore time.Time,
	notAfter time.Time,
) ([]byte, error) {
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      remote.Subject,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature |
			x509.KeyUsageCertSign |
			x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		SubjectKeyId:          remote.SubjectKeyId,
	}
	encoded, err := manager.IssueCertificate(ctx, armory.CertificateRequest{
		Role:             armory.RoleDeviceRootCA,
		Profile:          profileCrossCertificate,
		Template:         template,
		Parent:           parent,
		SubjectPublicKey: remote.PublicKey,
	})
	if err != nil {
		return nil, fmt.Errorf("TPM-backed cross-certificate issuance: %w", err)
	}
	certificate, err := x509.ParseCertificate(encoded)
	if err != nil {
		return nil, fmt.Errorf("parse issued cross-certificate: %w", err)
	}
	if err := certificate.CheckSignatureFrom(parent); err != nil {
		return nil, fmt.Errorf("verify issued cross-certificate: %w", err)
	}
	if certificate.SerialNumber.Cmp(serial) != 0 ||
		!certificate.IsCA ||
		!certificate.BasicConstraintsValid ||
		certificate.MaxPathLen != 0 ||
		!certificate.MaxPathLenZero ||
		certificate.Subject.String() != remote.Subject.String() ||
		!samePublicKey(certificate.PublicKey, remote.PublicKey) {
		return nil, errors.New("issued cross-certificate does not match remote CA input")
	}
	if certificate.NotBefore.Before(notBefore) ||
		certificate.NotAfter.After(notAfter) {
		return nil, errors.New("issued cross-certificate validity exceeds its grant")
	}
	return encoded, nil
}

func validateIssuedMTLSCertificate(
	certificate *x509.Certificate,
	parent *x509.Certificate,
	template *x509.Certificate,
	serial *big.Int,
	subjectPublicKey crypto.PublicKey,
	notBefore time.Time,
	notAfter time.Time,
) error {
	if err := certificate.CheckSignatureFrom(parent); err != nil {
		return fmt.Errorf("verify issued mTLS certificate: %w", err)
	}
	if certificate.SerialNumber.Cmp(serial) != 0 ||
		certificate.IsCA ||
		!certificate.BasicConstraintsValid ||
		certificate.KeyUsage != x509.KeyUsageDigitalSignature ||
		!samePublicKey(certificate.PublicKey, subjectPublicKey) {
		return errors.New("issued mTLS certificate does not match the authorized profile")
	}
	if err := checkNames(certificate, template); err != nil {
		return fmt.Errorf("issued mTLS certificate does not match the authorized profile: %w", err)
	}
	if len(certificate.ExtKeyUsage) != 2 ||
		!containsUsage(certificate.ExtKeyUsage, x509.ExtKeyUsageClientAuth) ||
		!containsUsage(certificate.ExtKeyUsage, x509.ExtKeyUsageServerAuth) ||
		len(certificate.UnknownExtKeyUsage) != 0 {
		return errors.New("issued mTLS certificate has invalid Extended Key Usage")
	}
	if certificate.NotBefore.Before(notBefore) ||
		certificate.NotAfter.After(notAfter) {
		return errors.New("issued mTLS certificate validity exceeds its grant")
	}
	return nil
}

// checkNames compares everything a certificate says about who it is for with the
// request: the subject and the alternative names, of any kind. It also refuses
// an extension that admiralty never asks for.
func checkNames(certificate, template *x509.Certificate) error {
	subject, err := asn1.Marshal(template.Subject.ToRDNSequence())
	if err != nil {
		return fmt.Errorf("marshal the requested subject: %w", err)
	}
	if !bytes.Equal(certificate.RawSubject, subject) {
		return fmt.Errorf("the subject is %q", certificate.Subject)
	}
	var uris []asn1.RawValue
	for _, uri := range template.URIs {
		uris = append(uris, asn1.RawValue{
			Class: asn1.ClassContextSpecific,
			Tag:   6, // uniformResourceIdentifier, RFC 5280 section 4.2.1.6
			Bytes: []byte(uri.String()),
		})
	}
	names, err := asn1.Marshal(uris)
	if err != nil {
		return fmt.Errorf("marshal the requested alternative names: %w", err)
	}
	found := false
	for _, extension := range certificate.Extensions {
		switch extension.Id.String() {
		case "2.5.29.17": // subject alternative name
			found = true
			if len(uris) == 0 || !bytes.Equal(extension.Value, names) {
				return errors.New("it has other alternative names")
			}
		case "2.5.29.14", // subject key identifier
			"2.5.29.15", // key usage
			"2.5.29.19", // basic constraints
			"2.5.29.35", // authority key identifier
			"2.5.29.37": // extended key usage
		default:
			return fmt.Errorf("it has the extension %s", extension.Id)
		}
	}
	if !found && len(uris) != 0 {
		return errors.New("it has no alternative name")
	}
	return nil
}

func samePublicKey(left, right crypto.PublicKey) bool {
	leftDER, leftErr := x509.MarshalPKIXPublicKey(left)
	rightDER, rightErr := x509.MarshalPKIXPublicKey(right)
	return leftErr == nil && rightErr == nil && bytes.Equal(leftDER, rightDER)
}

func containsUsage(usages []x509.ExtKeyUsage, expected x509.ExtKeyUsage) bool {
	for _, usage := range usages {
		if usage == expected {
			return true
		}
	}
	return false
}
