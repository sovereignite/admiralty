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

// SetupPolicy authorizes four calls, and denies every other operation.
//
// CreateDeviceCA with its three certificates, IssueMeshCA, IssueDeviceCertificate
// and AdoptDevice are for a caller on this machine's own socket:
// sovereignite-admiralty.socket gives that socket to root alone, and
// sovereignite-setup and drydock run as root. sovereignite-setup asks for a device's
// certificate only for the owner.
//
// AdoptDevice names the application that becomes the owner. sovereignite-setup has
// checked before that the application has the key of that name, and that it is on the
// machine's local network or is the owner. That a machine has one owner only is
// checked afterwards, when the record changes.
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
	caller, ok := peer.FromContext(ctx)
	if !ok || caller.Addr == nil || caller.Addr.Network() != "unix" {
		return AuthorizationGrant{}, ErrNotAuthorized
	}
	switch intent.Operation {
	case OperationCreateDeviceCA,
		OperationInitializeCA,
		OperationInitializeIssuingCA,
		OperationIssueMTLSCertificate,
		OperationIssueMeshCA,
		OperationIssueDeviceCertificate:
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
