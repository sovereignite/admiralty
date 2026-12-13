// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package admiralty

import (
	"context"
	"crypto/rand"
	"time"

	"google.golang.org/grpc/peer"
)

// setupGrantLifetime only has to outlast the validation that follows
// Authorize in the same call.
const setupGrantLifetime = time.Minute

// SetupPolicy authorizes the two operations of CreateDeviceCA for a caller on
// this machine's own socket: sovereignite-admiralty.socket gives that socket
// to root alone, and sovereignite-setup runs as root. It denies every other
// operation, and these two for a caller on any other transport.
type SetupPolicy struct {
	// CALifetime is how long a device CA certificate is valid. Without it no
	// device CA is created.
	CALifetime time.Duration
	// CertificateLifetime is how long the machine's own certificate is valid.
	// Without it none is issued.
	CertificateLifetime time.Duration
}

// Authorize implements AuthorizationPolicy.
func (p SetupPolicy) Authorize(
	ctx context.Context,
	intent AuthorizationIntent,
) (AuthorizationGrant, error) {
	var lifetime time.Duration
	switch intent.Operation {
	case OperationInitializeCA:
		lifetime = p.CALifetime
	case OperationIssueMTLSCertificate:
		lifetime = p.CertificateLifetime
	default:
		return AuthorizationGrant{}, ErrAuthorizationUnavailable
	}
	caller, ok := peer.FromContext(ctx)
	if !ok || caller.Addr == nil || caller.Addr.Network() != "unix" {
		return AuthorizationGrant{}, ErrNotAuthorized
	}
	if lifetime <= 0 {
		return AuthorizationGrant{}, ErrCertificateLifetimeUnset
	}
	now := time.Now().UTC()
	// A certificate carries whole seconds.
	notBefore := now.Truncate(time.Second)
	return AuthorizationGrant{
		GrantID:              rand.Text(),
		ExpectedRevision:     intent.CurrentRevision,
		ExpiresAt:            now.Add(setupGrantLifetime),
		CertificateNotBefore: notBefore,
		CertificateNotAfter:  notBefore.Add(lifetime),
	}, nil
}
