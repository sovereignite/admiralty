// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package admiralty

import (
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"slices"

	"github.com/sovereignite/signal/network"
)

// VerifiedMTLSPeer is immutable evidence extracted from a TLS 1.3 connection
// whose client has proven the key in its name. It intentionally contains no
// private key or authorization decision.
type VerifiedMTLSPeer struct {
	identity        DeviceIdentity
	certificateDER  []byte
	certificateHash [sha256.Size]byte
}

// Identity returns the authenticated canonical device identity.
func (p VerifiedMTLSPeer) Identity() DeviceIdentity {
	return p.identity
}

// CertificateDER returns a copy of the authenticated leaf certificate.
func (p VerifiedMTLSPeer) CertificateDER() []byte {
	return slices.Clone(p.certificateDER)
}

// CertificateSHA256 returns the authenticated leaf certificate fingerprint.
func (p VerifiedMTLSPeer) CertificateSHA256() [sha256.Size]byte {
	return p.certificateHash
}

// VerifyMutualTLSPeer returns the application at the other end of a TLS 1.3
// connection. network.CheckApplication says what its certificate has to be.
// Whether it may do anything is a separate decision of the policy.
func VerifyMutualTLSPeer(state tls.ConnectionState) (VerifiedMTLSPeer, error) {
	if !state.HandshakeComplete {
		return VerifiedMTLSPeer{}, errors.New("mTLS handshake is incomplete")
	}
	if state.Version != tls.VersionTLS13 {
		return VerifiedMTLSPeer{}, errors.New("mTLS requires TLS 1.3")
	}
	if len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil {
		return VerifiedMTLSPeer{}, errors.New("mTLS client certificate is required")
	}
	leaf := state.PeerCertificates[0]
	name, err := network.CheckApplication(leaf)
	if err != nil {
		return VerifiedMTLSPeer{}, err
	}
	identity, err := ParseDeviceSPIFFEID(name)
	if err != nil {
		return VerifiedMTLSPeer{}, fmt.Errorf("mTLS client SPIFFE ID: %w", err)
	}
	return VerifiedMTLSPeer{
		identity:        identity,
		certificateDER:  slices.Clone(leaf.Raw),
		certificateHash: sha256.Sum256(leaf.Raw),
	}, nil
}
