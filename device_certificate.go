// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package admiralty

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"time"

	"github.com/sovereignite/armory"
	"github.com/sovereignite/signal/network"
)

// profileDeviceClient is armory's profile for the client certificate of a device's
// key, which the issuing CA signs.
const profileDeviceClient = "sovereignite-device-client-v1"

// IssueDeviceCertificate returns a client certificate for the key in a PKCS #10
// request, signed by the issuing CA, and the issuing CA's certificate.
// sovereignite-setup asks for it for the owner's device, so a machine without an
// owner issues none. Every call signs a new certificate for the same key: that is
// how the device renews it.
func (s *Service) IssueDeviceCertificate(ctx context.Context, requestDER []byte) ([][]byte, error) {
	s.issueMu.Lock()
	defer s.issueMu.Unlock()
	current, now, err := s.currentState(ctx)
	if err != nil {
		return nil, err
	}
	if len(current.PendingCertificates) != 0 {
		return nil, errors.New("uncertain certificate issuance requires recovery")
	}
	grant, err := s.callPolicy(ctx, AuthorizationIntent{
		Operation:       OperationIssueDeviceCertificate,
		LocalIdentity:   s.config.Identity,
		CurrentRevision: current.Revision,
	}, current, now)
	if err != nil {
		return nil, err
	}
	if err := s.validateCertificateGrant(grant, OperationIssueDeviceCertificate, now); err != nil {
		return nil, err
	}
	request, err := parseDeviceRequest(requestDER)
	if err != nil {
		return nil, err
	}
	if ownerIn(current) == "" {
		return nil, ErrNoOwner
	}
	if len(current.IssuingCACertificate) == 0 {
		return nil, ErrNoDeviceCA
	}
	parent, err := x509.ParseCertificate(current.IssuingCACertificate)
	if err != nil {
		return nil, fmt.Errorf("parse the issuing CA: %w", err)
	}
	name, err := network.SPIFFEID(request.PublicKey.(*ecdsa.PublicKey))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCertificateRequest, err)
	}
	pending, err := s.reserveCertificate(
		current,
		grant,
		OperationIssueDeviceCertificate,
		"",
		"",
		name,
		request.RawSubjectPublicKeyInfo,
		now,
	)
	if err != nil {
		return nil, err
	}
	serial, _ := new(big.Int).SetString(pending.Serial, 10)
	certificate, err := issueDeviceClient(
		ctx,
		s.config.KeyManager,
		parent,
		name,
		request,
		serial,
		pending.NotBefore,
		pending.NotAfter,
	)
	bookkeepingCtx := context.WithoutCancel(ctx)
	if err != nil {
		return nil, s.burnPending(bookkeepingCtx, pending.ID, err)
	}
	// The record keeps no device certificate: the serial is all it needs.
	if err := s.finalizePending(
		bookkeepingCtx,
		pending.ID,
		func(*Snapshot, PendingCertificate, time.Time) error { return nil },
	); err != nil {
		return nil, s.burnPending(bookkeepingCtx, pending.ID, err)
	}
	return [][]byte{certificate.Raw, parent.Raw}, nil
}

// parseDeviceRequest returns a PKCS #10 request whose sender has proven that it has
// the key. A device's key is a P-256 key, as the Secure Enclave makes it.
func parseDeviceRequest(encoded []byte) (*x509.CertificateRequest, error) {
	request, err := x509.ParseCertificateRequest(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCertificateRequest, err)
	}
	if err := request.CheckSignature(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCertificateRequest, err)
	}
	key, ok := request.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%w: the key is not a P-256 key", ErrCertificateRequest)
	}
	return request, nil
}

// issueDeviceClient returns a new client certificate for a device's key, signed by
// the issuing CA. Its only name is the SPIFFE ID of the key. Only the key is taken
// from the request of the device. armory gets the request too, to check itself that
// its sender has the key.
func issueDeviceClient(
	ctx context.Context,
	manager CertificateKeyManager,
	parent *x509.Certificate,
	name string,
	request *x509.CertificateRequest,
	serial *big.Int,
	notBefore time.Time,
	notAfter time.Time,
) (*x509.Certificate, error) {
	if err := checkWithin(notAfter, parent); err != nil {
		return nil, err
	}
	spiffeURI, err := url.Parse(name)
	if err != nil {
		return nil, fmt.Errorf("parse the device's SPIFFE ID: %w", err)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		URIs:                  []*url.URL{spiffeURI},
	}
	encoded, err := manager.IssueCertificate(ctx, armory.CertificateRequest{
		Role:                  armory.RoleDeviceIssuingCA,
		Profile:               profileDeviceClient,
		Template:              template,
		Parent:                parent,
		SubjectPublicKey:      request.PublicKey,
		CertificateRequestDER: request.Raw,
	})
	if err != nil {
		return nil, fmt.Errorf("issue the device's certificate: %w", err)
	}
	certificate, err := x509.ParseCertificate(encoded)
	if err != nil {
		return nil, fmt.Errorf("parse the device's certificate: %w", err)
	}
	if err := certificate.CheckSignatureFrom(parent); err != nil {
		return nil, fmt.Errorf("verify the device's certificate: %w", err)
	}
	if certificate.SerialNumber.Cmp(serial) != 0 ||
		certificate.IsCA ||
		!certificate.BasicConstraintsValid ||
		certificate.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(certificate.ExtKeyUsage) != 1 ||
		certificate.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth ||
		len(certificate.UnknownExtKeyUsage) != 0 ||
		!samePublicKey(certificate.PublicKey, request.PublicKey) ||
		certificate.NotBefore.Before(notBefore) ||
		certificate.NotAfter.After(notAfter) {
		return nil, errors.New("the device's certificate does not match the request")
	}
	if err := checkNames(certificate, template); err != nil {
		return nil, fmt.Errorf("the device's certificate does not match the request: %w", err)
	}
	return certificate, nil
}
