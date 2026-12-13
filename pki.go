// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package admiralty

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"time"

	"github.com/sovereignite/armory"
)

const profileCrossCertificate = "sovereignite-federation-cross-certificate-v1"

// CertificateKeyManager is the narrow certificate boundary to the keys in the
// TPM or HSM. The Trust service never receives a crypto.Signer or private-key
// bytes.
type CertificateKeyManager interface {
	Metadata(context.Context, armory.Role) (armory.KeyMetadata, error)
	IssueCertificate(context.Context, armory.CertificateRequest) ([]byte, error)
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

func caPublicKey(
	ctx context.Context,
	manager CertificateKeyManager,
	role armory.Role,
) (crypto.PublicKey, error) {
	if isNil(manager) {
		return nil, errors.New("certificate key manager is unavailable")
	}
	metadata, err := manager.Metadata(ctx, role)
	if err != nil {
		return nil, fmt.Errorf("load the public key of %q: %w", role, err)
	}
	if metadata.Role != role ||
		metadata.Purpose != armory.PurposeCertificateAuthority ||
		len(metadata.PublicKeyDER) == 0 {
		return nil, fmt.Errorf("the key of %q has an invalid role or purpose", role)
	}
	publicKey, err := x509.ParsePKIXPublicKey(metadata.PublicKeyDER)
	if err != nil {
		return nil, fmt.Errorf("parse the public key of %q: %w", role, err)
	}
	return publicKey, nil
}

// issueCA returns a certificate signed by the device root CA: the root's own
// if root is nil, otherwise that of the issuing CA below it. The key manager
// signs one certificate per key and returns it on every later request, with the
// serial and validity of the first. So those two may differ from the requested
// ones.
func issueCA(
	ctx context.Context,
	manager CertificateKeyManager,
	identity DeviceIdentity,
	root *x509.Certificate,
	publicKey crypto.PublicKey,
	serial *big.Int,
	notBefore time.Time,
	notAfter time.Time,
) ([]byte, error) {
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
	if root != nil {
		template.Subject.OrganizationalUnit = []string{string(armory.RoleDeviceIssuingCA)}
		template.MaxPathLen = 0
		template.MaxPathLenZero = true
		request.Profile = armory.ProfileSubordinateCA
		request.Parent = root
	}
	encoded, err := manager.IssueCertificate(ctx, request)
	if err != nil {
		return nil, fmt.Errorf("issue the CA certificate: %w", err)
	}
	certificate, err := x509.ParseCertificate(encoded)
	if err != nil {
		return nil, fmt.Errorf("parse the CA certificate: %w", err)
	}
	if root == nil {
		root = certificate
	}
	if err := certificate.CheckSignatureFrom(root); err != nil {
		return nil, fmt.Errorf("verify the CA certificate: %w", err)
	}
	if !certificate.BasicConstraintsValid ||
		!certificate.IsCA ||
		certificate.KeyUsage != template.KeyUsage ||
		certificate.MaxPathLen != template.MaxPathLen ||
		certificate.MaxPathLenZero != template.MaxPathLenZero ||
		certificate.Subject.String() != template.Subject.String() ||
		!samePublicKey(certificate.PublicKey, publicKey) {
		return nil, errors.New("the CA certificate does not match the request")
	}
	return encoded, nil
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
		identity,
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
	identity DeviceIdentity,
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
		len(certificate.URIs) != 1 ||
		certificate.URIs[0] == nil ||
		certificate.URIs[0].String() != identity.SPIFFEID ||
		!samePublicKey(certificate.PublicKey, subjectPublicKey) {
		return errors.New("issued mTLS certificate does not match the authorized profile")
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

// checkValidNow returns ErrCertificateNotValid outside the certificate's own
// validity.
func checkValidNow(encoded []byte, now time.Time) error {
	certificate, err := x509.ParseCertificate(encoded)
	if err != nil {
		return fmt.Errorf("parse the certificate: %w", err)
	}
	if now.Before(certificate.NotBefore) || now.After(certificate.NotAfter) {
		return fmt.Errorf(
			"%w: %q is valid from %s until %s",
			ErrCertificateNotValid,
			certificate.Subject,
			certificate.NotBefore.UTC().Format(time.RFC3339),
			certificate.NotAfter.UTC().Format(time.RFC3339),
		)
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
