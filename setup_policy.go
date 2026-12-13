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

// SetupPolicy authorizes CreateDeviceCA and its three certificates for a caller on
// this machine's own socket: sovereignite-admiralty.socket gives that socket
// to root alone, and sovereignite-setup runs as root. It denies every other
// operation, and these for a caller on any other transport.
type SetupPolicy struct {
	// Lifetimes is how long the three certificates are valid. Without all three
	// none is created.
	Lifetimes CertificateLifetimes
}

// Authorize implements AuthorizationPolicy.
func (p SetupPolicy) Authorize(
	ctx context.Context,
	intent AuthorizationIntent,
) (AuthorizationGrant, error) {
	switch intent.Operation {
	case OperationCreateDeviceCA,
		OperationInitializeCA,
		OperationInitializeIssuingCA,
		OperationIssueMTLSCertificate:
	default:
		return AuthorizationGrant{}, ErrAuthorizationUnavailable
	}
	caller, ok := peer.FromContext(ctx)
	if !ok || caller.Addr == nil || caller.Addr.Network() != "unix" {
		return AuthorizationGrant{}, ErrNotAuthorized
	}
	if err := p.Lifetimes.check(); err != nil {
		return AuthorizationGrant{}, err
	}
	now := time.Now().UTC()
	// A certificate carries whole seconds.
	notBefore := now.Truncate(time.Second)
	return AuthorizationGrant{
		GrantID:              rand.Text(),
		ExpectedRevision:     intent.CurrentRevision,
		ExpiresAt:            now.Add(setupGrantLifetime),
		CertificateNotBefore: notBefore,
		CertificateNotAfter:  notBefore.Add(p.Lifetimes.of(intent.Operation)),
	}, nil
}
