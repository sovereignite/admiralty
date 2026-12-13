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

// SetupPolicy authorizes three calls, and denies every other operation.
//
// CreateDeviceCA with its three certificates, and IssueMeshCA, are for a caller on
// this machine's own socket: sovereignite-admiralty.socket gives that socket to root
// alone, and sovereignite-setup and drydock run as root.
//
// AdoptDevice is for an application that has proven its key, which becomes the
// owner. Who may call it is checked before, by the port of signal/network: an
// application on the machine's local network, or the owner. That a machine has one
// owner only is checked afterwards, when the record changes.
type SetupPolicy struct {
	// Lifetimes is how long the certificates are valid. If one is missing, none is
	// created.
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
		OperationIssueMTLSCertificate,
		OperationIssueMeshCA:
	case OperationAdopt:
		if intent.Peer.Identity() == (DeviceIdentity{}) {
			return AuthorizationGrant{}, ErrNotAuthorized
		}
		return AuthorizationGrant{
			GrantID:           rand.Text(),
			ExpectedRevision:  intent.CurrentRevision,
			ExpiresAt:         time.Now().Add(setupGrantLifetime),
			OwnershipRole:     OwnershipRoleOwner,
			RelationshipPhase: RelationshipPhaseAuthorized,
		}, nil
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
