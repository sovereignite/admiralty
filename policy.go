// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package admiralty

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Operation identifies one action that requires an explicit authorization
// decision. It is an internal domain value and does not add a public RPC.
type Operation string

const (
	// OperationCreateDeviceCA is the call itself. The operations for the three
	// certificates follow only if one has to be issued.
	OperationCreateDeviceCA Operation = "create-device-ca"
	// OperationIssueMeshCA is for the CA of the cluster's mesh, whose key is made in
	// the cluster.
	OperationIssueMeshCA Operation = "issue-mesh-ca"
	// OperationIssueDeviceCertificate is for the client certificate of a device's
	// key, which the device makes.
	OperationIssueDeviceCertificate Operation = "issue-device-certificate"
	OperationListRelationships      Operation = "list-relationships"
	OperationAdopt                  Operation = "adopt"
	OperationRevokeRelationship     Operation = "revoke-relationship"
	OperationInitializeCA           Operation = "initialize-ca"
	OperationInitializeIssuingCA    Operation = "initialize-issuing-ca"
	OperationIssueMTLSCertificate   Operation = "issue-mtls-certificate"
	OperationRevokeCertificate      Operation = "revoke-certificate"
	OperationFederate               Operation = "federate"
)

// OwnershipRole is the explicit authority held by one adopted principal.
type OwnershipRole string

const (
	OwnershipRoleOwner       OwnershipRole = "owner"
	OwnershipRoleBackupAdmin OwnershipRole = "backup-admin"
)

// RelationshipPhase is the durable adoption/ownership state.
type RelationshipPhase string

const (
	RelationshipPhaseProvisional RelationshipPhase = "provisional"
	RelationshipPhaseAuthorized  RelationshipPhase = "authorized"
	RelationshipPhaseRevoked     RelationshipPhase = "revoked"
)

// FederationRole records explicit hub-and-spoke membership. A directed edge is
// still required; membership never implies a reverse or spoke-to-spoke edge.
type FederationRole string

const (
	FederationRoleHub   FederationRole = "hub"
	FederationRoleSpoke FederationRole = "spoke"
)

// AuthorizationIntent is public-only input to the injected policy. The policy
// must bind any external approval transcript and proof of possession to this
// authenticated peer and the exact current revision.
type AuthorizationIntent struct {
	Operation         Operation
	Peer              VerifiedMTLSPeer
	LocalIdentity     DeviceIdentity
	TargetPeerID      string
	RelationshipID    string
	CertificateID     string
	RemoteTrustDomain string
	CurrentRevision   uint64
}

// AuthorizationGrant is the smallest fail-closed result consumed by the
// domain core. GrantID is treated as sensitive approval material: only its
// domain-separated digest is persisted.
type AuthorizationGrant struct {
	GrantID              string
	ExpectedRevision     uint64
	ExpiresAt            time.Time
	OwnershipRole        OwnershipRole
	RelationshipPhase    RelationshipPhase
	RelatedRelationship  string
	LocalFederationRole  FederationRole
	RemoteFederationRole FederationRole
	SourceGeneration     uint64
	CertificateNotBefore time.Time
	CertificateNotAfter  time.Time
}

// CertificateLifetimes are the validity periods of the three certificates of
// CreateDeviceCA. None has a default.
type CertificateLifetimes struct {
	// RootCA is for the device root CA, which signs the CAs below it.
	RootCA time.Duration
	// IssuingCA is for the CA below the root that signs the machine's own
	// certificate.
	IssuingCA time.Duration
	// MeshCA is for the CA below the root that the cluster's mesh has.
	MeshCA time.Duration
	// Device is for the machine's own certificate.
	Device time.Duration
	// DeviceClient is for the client certificate of the owner's device.
	DeviceClient time.Duration
}

// check names every lifetime that is not set. The key manager keeps the first
// certificate it signs for a CA, so no request is made before all of them are
// set.
func (l CertificateLifetimes) check() error {
	var missing []string
	for _, lifetime := range []struct {
		name  string
		value time.Duration
	}{
		{"device root CA", l.RootCA},
		{"issuing CA", l.IssuingCA},
		{"mesh CA", l.MeshCA},
		{"device certificate", l.Device},
		{"device client certificate", l.DeviceClient},
	} {
		if lifetime.value <= 0 {
			missing = append(missing, lifetime.name)
		}
	}
	if len(missing) != 0 {
		return fmt.Errorf("%w: %s", ErrCertificateLifetimeUnset, strings.Join(missing, ", "))
	}
	return nil
}

// Validate refuses lifetimes with which a certificate would outlive the one
// that signed it: a CA certificate is renewed in the last third of its life, so
// everything it signs has to fit into a third. It ignores a lifetime that is not
// set.
func (l CertificateLifetimes) Validate() error {
	for _, below := range []struct {
		name  string
		value time.Duration
	}{{"issuing", l.IssuingCA}, {"mesh", l.MeshCA}} {
		if l.RootCA > 0 && below.value > l.RootCA/3 {
			return fmt.Errorf(
				"the %s CA's lifetime of %s is longer than a third of the device root CA's of %s",
				below.name,
				below.value,
				l.RootCA,
			)
		}
	}
	for _, below := range []struct {
		name  string
		value time.Duration
	}{{"device", l.Device}, {"device client", l.DeviceClient}} {
		if l.IssuingCA > 0 && below.value > l.IssuingCA/3 {
			return fmt.Errorf(
				"the %s certificate's lifetime of %s is longer than a third of the issuing CA's of %s",
				below.name,
				below.value,
				l.IssuingCA,
			)
		}
	}
	return nil
}

func (l CertificateLifetimes) of(operation Operation) time.Duration {
	switch operation {
	case OperationInitializeCA:
		return l.RootCA
	case OperationInitializeIssuingCA:
		return l.IssuingCA
	case OperationIssueMeshCA:
		return l.MeshCA
	case OperationIssueMTLSCertificate:
		return l.Device
	case OperationIssueDeviceCertificate:
		return l.DeviceClient
	default:
		return 0
	}
}

// AuthorizationPolicy supplies first-trust and all subsequent mutation
// authorization. A nil or typed-nil policy always denies every mutation.
//
// The unresolved v5 first-trust transcript, issuer hierarchy, and federation
// topology decisions belong behind this boundary; implementations must never
// weaken mTLS to satisfy them.
type AuthorizationPolicy interface {
	Authorize(context.Context, AuthorizationIntent) (AuthorizationGrant, error)
}

// AuthorizationPolicyFunc adapts a function to AuthorizationPolicy.
type AuthorizationPolicyFunc func(
	context.Context,
	AuthorizationIntent,
) (AuthorizationGrant, error)

// Authorize implements AuthorizationPolicy.
func (f AuthorizationPolicyFunc) Authorize(
	ctx context.Context,
	intent AuthorizationIntent,
) (AuthorizationGrant, error) {
	if f == nil {
		return AuthorizationGrant{}, ErrAuthorizationUnavailable
	}
	return f(ctx, intent)
}

var grantIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)

func validateGrant(
	grant AuthorizationGrant,
	expectedRevision uint64,
	now time.Time,
	maximumLifetime time.Duration,
) error {
	if !grantIDPattern.MatchString(grant.GrantID) {
		return errors.New("authorization grant ID is invalid")
	}
	if grant.ExpectedRevision != expectedRevision {
		return ErrStaleGeneration
	}
	if grant.ExpiresAt.IsZero() || !grant.ExpiresAt.After(now) {
		return errors.New("authorization grant is expired")
	}
	if maximumLifetime <= 0 ||
		grant.ExpiresAt.After(now.Add(maximumLifetime)) {
		return errors.New("authorization grant exceeds the configured lifetime")
	}
	return nil
}
