// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package admiralty

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"reflect"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sovereignite/armory"
)

const (
	grantDigestDomain               = "github.com/sovereignite/sovereignite/trust-authorization-grant/v1\x00"
	relationshipDigestDomain        = "github.com/sovereignite/sovereignite/trust-relationship/v1\x00"
	uncertainRevocationDigestDomain = "github.com/sovereignite/sovereignite/trust-uncertain-revocation/v1\x00"
)

// Clock makes persisted transition times deterministic in tests.
type Clock interface {
	Now() time.Time
}

type systemClock struct{}

func (systemClock) Now() time.Time {
	return time.Now()
}

// ServiceConfig contains only internal dependencies and fixed limits. It does
// not define a listener or extend the sovereignite.v1 API.
type ServiceConfig struct {
	Identity              DeviceIdentity
	Store                 Store
	KeyManager            CertificateKeyManager
	Policy                AuthorizationPolicy
	FederationMaterial    FederationMaterialProvider
	PublicSnapshotBuilder PublicSnapshotBuilder
	Publisher             Publisher
	Clock                 Clock
	MaximumGrantLifetime  time.Duration
	// MaximumCertificateLifetimes limits what the policy may grant for the
	// certificates of CreateDeviceCA. Until all three are set, that call returns
	// ErrCertificateLifetimeUnset.
	MaximumCertificateLifetimes CertificateLifetimes
	// MaximumCrossCertificateLifetime limits what the policy may grant for a
	// federation cross-certificate. Until it is set, Federate returns
	// ErrCertificateLifetimeUnset.
	MaximumCrossCertificateLifetime time.Duration
}

// Service owns the durable Trust domain core.
type Service struct {
	openMu    sync.Mutex
	mu        sync.Mutex
	publishMu sync.Mutex
	// issueMu is held from reading the record to the last change of it, by everything
	// that setup and the application can do at the same time.
	issueMu  sync.Mutex
	createMu sync.Mutex
	// created is the last answer of createDeviceCA.
	created atomic.Pointer[DeviceCertificates]

	config   ServiceConfig
	opened   bool
	snapshot Snapshot
}

// NewService validates immutable identity and safety bounds without performing
// I/O. Missing policy/builder/publisher/issuer seams are retained so read-only
// startup can explain the exact fail-closed gate.
func NewService(config ServiceConfig) (*Service, error) {
	identity, err := DeriveDeviceIdentity(
		config.Identity.CanonicalIPNS,
		config.Identity.PeerID,
	)
	if err != nil {
		return nil, fmt.Errorf("configure trust identity: %w", err)
	}
	if identity != config.Identity {
		return nil, errors.New("configured trust identity fields are inconsistent")
	}
	if isNil(config.Store) {
		return nil, errors.New("trust state store is required")
	}
	if config.Clock == nil {
		config.Clock = systemClock{}
	}
	if config.MaximumGrantLifetime <= 0 {
		return nil, errors.New("maximum authorization grant lifetime is required")
	}
	if err := config.MaximumCertificateLifetimes.Validate(); err != nil {
		return nil, err
	}
	if !isNil(config.KeyManager) {
		config.KeyManager = namedKeyManager{config.KeyManager}
	}
	return &Service{config: config}, nil
}

// Open loads and validates durable state. First open atomically binds the
// state root to the configured lifetime identity and picks the first serial at
// random: the CA key outlives the state, so counting from one again would give
// two certificates of the same CA one serial.
//
// A record of another identity is from before the machine got new keys. It is
// replaced, and only the relationships that are not revoked stay: the owner keeps
// the machine, but the old certificates belong to the old keys.
func (s *Service) Open(ctx context.Context) error {
	if ctx == nil {
		return errors.New("trust open context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.openMu.Lock()
	defer s.openMu.Unlock()
	s.mu.Lock()
	if s.opened {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()
	snapshot, err := s.config.Store.Load()
	if err != nil {
		return fmt.Errorf("load trust state: %w", err)
	}
	for attempt := 0; attempt < 8; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := validateSnapshot(snapshot); err != nil {
			return fmt.Errorf("validate loaded trust state: %w", err)
		}
		if snapshot.Revision == 0 {
			next := cloneSnapshot(snapshot)
			next.Identity = s.config.Identity
			next.Revision = 1
			next.NextSerial = randomFirstSerial()
			if err := s.config.Store.Commit(0, next); err != nil {
				if !errors.Is(err, ErrRevisionConflict) {
					return fmt.Errorf("initialize trust state: %w", err)
				}
				snapshot, err = s.config.Store.Load()
				if err != nil {
					return fmt.Errorf("reload initialized trust state: %w", err)
				}
				continue
			}
			snapshot = next
		} else if snapshot.Identity != s.config.Identity {
			next := emptySnapshot()
			next.Identity = s.config.Identity
			next.Revision = snapshot.Revision + 1
			next.NextSerial = randomFirstSerial()
			for id, relationship := range snapshot.Relationships {
				if relationship.Phase == RelationshipPhaseRevoked {
					continue
				}
				relationship.TargetPeerID = next.Identity.PeerID
				next.Relationships[id] = relationship
			}
			if err := s.config.Store.Commit(snapshot.Revision, next); err != nil {
				if !errors.Is(err, ErrRevisionConflict) {
					return fmt.Errorf("start the record of a new identity: %w", err)
				}
				snapshot, err = s.config.Store.Load()
				if err != nil {
					return fmt.Errorf("reload trust state: %w", err)
				}
				continue
			}
			snapshot = next
		}
		if len(snapshot.PendingCertificates) != 0 {
			now := s.config.Clock.Now().UTC()
			next := cloneSnapshot(snapshot)
			next.Revision++
			for id, pending := range next.PendingCertificates {
				burnSerial(&next, pending.Serial, now)
				delete(next.PendingCertificates, id)
			}
			if err := s.attachOutboxWithBuilder(ctx, &next, now); err != nil {
				return fmt.Errorf("publish uncertain certificate serials: %w", err)
			}
			if err := s.config.Store.Commit(snapshot.Revision, next); err != nil {
				if !errors.Is(err, ErrRevisionConflict) {
					return fmt.Errorf("burn uncertain certificate serials: %w", err)
				}
				snapshot, err = s.config.Store.Load()
				if err != nil {
					return fmt.Errorf("reload recovered trust state: %w", err)
				}
				continue
			}
			snapshot = next
		}
		s.mu.Lock()
		s.snapshot = cloneSnapshot(snapshot)
		s.opened = true
		s.mu.Unlock()
		return nil
	}
	return ErrRevisionConflict
}

// Snapshot returns a validated deep copy for internal inspection and tests.
func (s *Service) Snapshot() (Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.opened {
		return Snapshot{}, errors.New("trust service is not open")
	}
	return cloneSnapshot(s.snapshot), nil
}

// ListTrustRelationships returns the authorized relationships and the federation
// edges to an adopted principal.
func (s *Service) ListTrustRelationships(
	ctx context.Context,
	state tls.ConnectionState,
) ([]RelationshipRecord, []FederationRecord, error) {
	peer, current, now, err := s.authorizedInput(
		ctx,
		state,
		OperationListRelationships,
		"",
		"",
		"",
	)
	if err != nil {
		return nil, nil, err
	}
	if _, err := requireAuthorizedPrincipal(current, peer, false); err != nil {
		return nil, nil, err
	}
	if _, err := s.callPolicy(ctx, AuthorizationIntent{
		Operation:       OperationListRelationships,
		Peer:            peer,
		LocalIdentity:   s.config.Identity,
		CurrentRevision: current.Revision,
	}, current, now); err != nil {
		return nil, nil, err
	}
	relationships, err := s.GetTrustRelationships()
	if err != nil {
		return nil, nil, err
	}
	federations, err := s.GetFederations()
	return relationships, federations, err
}

// GetTrustRelationships returns only currently authorized relationships.
// Provisional and revoked records remain internal because the committed proto
// has no phase field for them.
func (s *Service) GetTrustRelationships() ([]RelationshipRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.opened {
		return nil, errors.New("trust service is not open")
	}
	return sortedRelationshipRecords(s.snapshot.Relationships), nil
}

// GetFederations returns explicit directed edges sorted by target domain.
func (s *Service) GetFederations() ([]FederationRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.opened {
		return nil, errors.New("trust service is not open")
	}
	result := make([]FederationRecord, 0, len(s.snapshot.Federations))
	for _, federation := range s.snapshot.Federations {
		federation.RemoteCACertificate = slices.Clone(federation.RemoteCACertificate)
		federation.CrossCertificate = slices.Clone(federation.CrossCertificate)
		result = append(result, federation)
	}
	sort.Slice(result, func(left, right int) bool {
		return result[left].TargetDomain < result[right].TargetDomain
	})
	return result, nil
}

// Adopt applies an injected authorization grant to the exact local target selected
// by the committed RPC. The caller has checked that the application has the key of
// its name. The owner gets the relationship that already exists.
func (s *Service) Adopt(
	ctx context.Context,
	application DeviceIdentity,
	targetPeerID string,
) (RelationshipRecord, error) {
	s.issueMu.Lock()
	defer s.issueMu.Unlock()
	current, now, err := s.currentState(ctx)
	if err != nil {
		return RelationshipRecord{}, err
	}
	peer := VerifiedMTLSPeer{identity: application}
	if targetPeerID != s.config.Identity.PeerID {
		return RelationshipRecord{}, errors.New("adoption target is not the local device")
	}
	if relationship, err := requireAuthorizedPrincipal(current, peer, true); err == nil {
		return relationship, nil
	}
	grant, err := s.callPolicy(ctx, AuthorizationIntent{
		Operation:       OperationAdopt,
		Peer:            peer,
		LocalIdentity:   s.config.Identity,
		TargetPeerID:    targetPeerID,
		CurrentRevision: current.Revision,
	}, current, now)
	if err != nil {
		return RelationshipRecord{}, err
	}

	next := cloneSnapshot(current)
	next.Revision++
	relationship, err := applyAdoption(
		&next,
		peer,
		grant,
		now,
	)
	if err != nil {
		return RelationshipRecord{}, err
	}
	recordAppliedGrant(&next, grant, OperationAdopt, now)
	if err := s.attachOutboxWithBuilder(ctx, &next, now); err != nil {
		return RelationshipRecord{}, err
	}
	if err := s.commitCandidate(current.Revision, next); err != nil {
		return RelationshipRecord{}, err
	}
	return relationship, nil
}

// RevokeTrust atomically revokes one relationship and every certificate bound
// to it before public publication is attempted.
func (s *Service) RevokeTrust(
	ctx context.Context,
	state tls.ConnectionState,
	relationshipID string,
) error {
	peer, current, now, err := s.authorizedInput(
		ctx,
		state,
		OperationRevokeRelationship,
		"",
		relationshipID,
		"",
	)
	if err != nil {
		return err
	}
	if !certificateIDPattern.MatchString(relationshipID) {
		return errors.New("relationship ID is invalid")
	}
	if _, err := requireAuthorizedPrincipal(current, peer, true); err != nil {
		return err
	}
	relationship, exists := current.Relationships[relationshipID]
	if !exists || relationship.Phase == RelationshipPhaseRevoked {
		return ErrNotAuthorized
	}
	grant, err := s.callPolicy(ctx, AuthorizationIntent{
		Operation:       OperationRevokeRelationship,
		Peer:            peer,
		LocalIdentity:   s.config.Identity,
		RelationshipID:  relationshipID,
		CurrentRevision: current.Revision,
	}, current, now)
	if err != nil {
		return err
	}

	next := cloneSnapshot(current)
	next.Revision++
	relationship.Phase = RelationshipPhaseRevoked
	relationship.Generation++
	relationship.UpdatedAt = now
	next.Relationships[relationshipID] = relationship
	for id, certificate := range next.Certificates {
		if certificate.RelationshipID != relationshipID ||
			certificate.Status == CertificateStatusRevoked {
			continue
		}
		certificate.Status = CertificateStatusRevoked
		certificate.RevokedAt = now
		next.Certificates[id] = certificate
		next.Revocations[id] = RevocationRecord{
			CertificateID:  id,
			Serial:         certificate.Serial,
			Kind:           RevocationKindMTLS,
			CertificateDER: slices.Clone(certificate.DER),
			RevokedAt:      now,
		}
	}
	recordAppliedGrant(&next, grant, OperationRevokeRelationship, now)
	if err := s.attachPublicOutbox(ctx, &next, now); err != nil {
		return err
	}
	return s.commitCandidate(current.Revision, next)
}

// InitializeLocalCA gets the certificate of the device root CA from the key
// manager, which keeps it, and has it renewed when that is due. It remains
// disabled unless the injected policy authorizes it.
func (s *Service) InitializeLocalCA(ctx context.Context) ([]byte, error) {
	return s.initializeCA(ctx, OperationInitializeCA, armory.RoleDeviceRootCA)
}

// InitializeIssuingCA gets the certificate of the CA below the device root CA
// from the key manager, which keeps it, and has it renewed when that is due. It
// remains disabled unless the injected policy
// authorizes it.
func (s *Service) InitializeIssuingCA(ctx context.Context) ([]byte, error) {
	return s.initializeCA(ctx, OperationInitializeIssuingCA, armory.RoleDeviceIssuingCA)
}

func (s *Service) initializeCA(
	ctx context.Context,
	operation Operation,
	role armory.Role,
) ([]byte, error) {
	s.issueMu.Lock()
	defer s.issueMu.Unlock()
	current, now, err := s.currentState(ctx)
	if err != nil {
		return nil, err
	}
	if len(current.PendingCertificates) != 0 {
		return nil, errors.New("uncertain certificate issuance requires recovery")
	}
	var root *x509.Certificate
	if operation == OperationInitializeIssuingCA {
		root, err = x509.ParseCertificate(current.ActiveCACertificate)
		if err != nil {
			return nil, fmt.Errorf("device root CA is not initialized: %w", err)
		}
	}
	grant, err := s.callPolicy(ctx, AuthorizationIntent{
		Operation:       operation,
		LocalIdentity:   s.config.Identity,
		CurrentRevision: current.Revision,
	}, current, now)
	if err != nil {
		return nil, err
	}
	if err := s.validateCertificateGrant(grant, operation, now); err != nil {
		return nil, err
	}
	publicKey, err := rolePublicKey(
		ctx,
		s.config.KeyManager,
		role,
		armory.PurposeCertificateAuthority,
	)
	if err != nil {
		return nil, err
	}
	publicKeyDER, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return nil, fmt.Errorf("marshal the public key of %q: %w", role, err)
	}
	pending, err := s.reserveCertificate(
		current,
		grant,
		operation,
		"",
		"",
		s.config.Identity.SPIFFEID,
		publicKeyDER,
		now,
	)
	if err != nil {
		return nil, err
	}
	serial, _ := new(big.Int).SetString(pending.Serial, 10)
	issue := func(renewal bool) (*x509.Certificate, error) {
		return issueCA(
			ctx,
			s.config.KeyManager,
			s.config.Identity,
			root,
			publicKey,
			serial,
			pending.NotBefore,
			pending.NotAfter,
			renewal,
		)
	}
	// The ordinary request is always the first one: after a renewal whose answer
	// was lost, armory already keeps the new certificate.
	certificate, err := issue(false)
	if err == nil && renewalDue(certificate, now) {
		certificate, err = issue(true)
	}
	if err != nil {
		return nil, s.burnPending(context.WithoutCancel(ctx), pending.ID, err)
	}
	encoded := certificate.Raw

	bookkeepingCtx := context.WithoutCancel(ctx)
	err = s.finalizePending(
		bookkeepingCtx,
		pending.ID,
		func(next *Snapshot, _ PendingCertificate, completedAt time.Time) error {
			if operation == OperationInitializeIssuingCA {
				next.IssuingCACertificate = slices.Clone(encoded)
				return nil
			}
			if bytes.Equal(next.ActiveCACertificate, encoded) {
				return nil
			}
			next.ActiveCACertificate = slices.Clone(encoded)
			next.ActiveCAID = certificateID(encoded)
			next.Bundles[s.config.Identity.TrustDomain] = TrustBundleRecord{
				TrustDomain:    s.config.Identity.TrustDomain,
				Generation:     next.Bundles[s.config.Identity.TrustDomain].Generation + 1,
				CACertificates: [][]byte{slices.Clone(encoded)},
				UpdatedAt:      completedAt,
			}
			return nil
		},
	)
	if err != nil {
		return nil, s.burnPending(bookkeepingCtx, pending.ID, err)
	}
	return slices.Clone(encoded), nil
}

// IssueMeshCA returns the certificate of the mesh's CA for the key in a PKCS #10
// request, and that of the device root CA, which signed it. The same key gets the
// same certificate until that is due for renewal.
func (s *Service) IssueMeshCA(ctx context.Context, requestDER []byte) ([][]byte, error) {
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
		Operation:       OperationIssueMeshCA,
		LocalIdentity:   s.config.Identity,
		CurrentRevision: current.Revision,
	}, current, now)
	if err != nil {
		return nil, err
	}
	if err := s.validateCertificateGrant(grant, OperationIssueMeshCA, now); err != nil {
		return nil, err
	}
	request, err := parseMeshCARequest(requestDER)
	if err != nil {
		return nil, err
	}
	if len(current.ActiveCACertificate) == 0 {
		return nil, ErrNoDeviceCA
	}
	if len(current.MeshCACertificate) != 0 {
		kept, err := x509.ParseCertificate(current.MeshCACertificate)
		if err != nil {
			return nil, fmt.Errorf("parse the mesh CA certificate: %w", err)
		}
		if samePublicKey(kept.PublicKey, request.PublicKey) && !renewalDue(kept, now) {
			return [][]byte{current.MeshCACertificate, current.ActiveCACertificate}, nil
		}
	}
	root, err := x509.ParseCertificate(current.ActiveCACertificate)
	if err != nil {
		return nil, fmt.Errorf("parse the device root CA: %w", err)
	}
	pending, err := s.reserveCertificate(
		current,
		grant,
		OperationIssueMeshCA,
		"",
		"",
		s.config.Identity.SPIFFEID,
		request.RawSubjectPublicKeyInfo,
		now,
	)
	if err != nil {
		return nil, err
	}
	serial, _ := new(big.Int).SetString(pending.Serial, 10)
	certificate, err := issueMeshCA(
		ctx,
		s.config.KeyManager,
		s.config.Identity,
		root,
		request,
		serial,
		pending.NotBefore,
		pending.NotAfter,
	)
	bookkeepingCtx := context.WithoutCancel(ctx)
	if err != nil {
		return nil, s.burnPending(bookkeepingCtx, pending.ID, err)
	}
	if err := s.finalizePending(
		bookkeepingCtx,
		pending.ID,
		func(next *Snapshot, _ PendingCertificate, _ time.Time) error {
			next.MeshCACertificate = slices.Clone(certificate.Raw)
			return nil
		},
	); err != nil {
		return nil, s.burnPending(bookkeepingCtx, pending.ID, err)
	}
	return [][]byte{certificate.Raw, root.Raw}, nil
}

// IssueLocalMTLSCertificate issues only the canonical local device identity.
// Mobile/client subject namespaces and enrollment remain blocked by D-004 and
// are not generalized here.
func (s *Service) IssueLocalMTLSCertificate(ctx context.Context) ([]byte, error) {
	s.issueMu.Lock()
	defer s.issueMu.Unlock()
	current, now, err := s.currentState(ctx)
	if err != nil {
		return nil, err
	}
	if len(current.PendingCertificates) != 0 {
		return nil, errors.New("uncertain certificate issuance requires recovery")
	}
	if len(current.IssuingCACertificate) == 0 {
		return nil, errors.New("issuing CA is not initialized")
	}
	grant, err := s.callPolicy(ctx, AuthorizationIntent{
		Operation:       OperationIssueMTLSCertificate,
		LocalIdentity:   s.config.Identity,
		CurrentRevision: current.Revision,
	}, current, now)
	if err != nil {
		return nil, err
	}
	if err := s.validateCertificateGrant(grant, OperationIssueMTLSCertificate, now); err != nil {
		return nil, err
	}
	publicKey, err := rolePublicKey(
		ctx,
		s.config.KeyManager,
		armory.RoleDeviceIPNSIdentity,
		armory.PurposeDeviceIPNSIdentity,
	)
	if err != nil {
		return nil, err
	}
	parent, err := x509.ParseCertificate(current.IssuingCACertificate)
	if err != nil {
		return nil, fmt.Errorf("parse issuing CA: %w", err)
	}
	subjectPublicKeyDER, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return nil, fmt.Errorf("marshal local device public key: %w", err)
	}
	pending, err := s.reserveCertificate(
		current,
		grant,
		OperationIssueMTLSCertificate,
		"",
		"",
		s.config.Identity.SPIFFEID,
		subjectPublicKeyDER,
		now,
	)
	if err != nil {
		return nil, err
	}
	serial, _ := new(big.Int).SetString(pending.Serial, 10)
	encoded, err := issueMTLSLeaf(
		ctx,
		s.config.KeyManager,
		parent,
		s.config.Identity,
		serial,
		publicKey,
		pending.NotBefore,
		pending.NotAfter,
	)
	if err != nil {
		return nil, s.burnPending(context.WithoutCancel(ctx), pending.ID, err)
	}
	certificate, _ := x509.ParseCertificate(encoded)
	record := CertificateRecord{
		ID:                  certificateID(encoded),
		SPIFFEID:            s.config.Identity.SPIFFEID,
		Serial:              serial.String(),
		DER:                 slices.Clone(encoded),
		IssuerDER:           slices.Clone(parent.Raw),
		SubjectPublicKeyDER: slices.Clone(certificate.RawSubjectPublicKeyInfo),
		NotBefore:           certificate.NotBefore.UTC(),
		NotAfter:            certificate.NotAfter.UTC(),
		Status:              CertificateStatusActive,
		IssuedAt:            pending.CreatedAt,
	}
	bookkeepingCtx := context.WithoutCancel(ctx)
	err = s.finalizePending(
		bookkeepingCtx,
		pending.ID,
		func(next *Snapshot, _ PendingCertificate, completedAt time.Time) error {
			record.IssuedAt = completedAt
			if _, exists := next.Certificates[record.ID]; exists {
				return errors.New("issued certificate already exists")
			}
			// Every renewal adds one, so drop those that have ended.
			// A revocation refers to the record of its certificate.
			maps.DeleteFunc(next.Certificates, func(_ string, old CertificateRecord) bool {
				return old.SPIFFEID == record.SPIFFEID &&
					old.Status == CertificateStatusActive &&
					completedAt.After(old.NotAfter)
			})
			next.Certificates[record.ID] = record
			return nil
		},
	)
	if err != nil {
		return nil, s.burnPending(bookkeepingCtx, pending.ID, err)
	}
	return slices.Clone(encoded), nil
}

// DeviceCertificates are the DER certificates CreateDeviceCA returns.
type DeviceCertificates struct {
	RootCA    []byte
	IssuingCA []byte
	Device    []byte
}

// AuthorizeSetup asks the policy whether the caller may call CreateDeviceCA, and
// checks that this service's identity belongs to the machine's identity key:
// the key manager keeps the first root certificate, with the name it has.
func (s *Service) AuthorizeSetup(ctx context.Context) error {
	current, now, err := s.currentState(ctx)
	if err != nil {
		return err
	}
	if _, err := s.callPolicy(ctx, AuthorizationIntent{
		Operation:       OperationCreateDeviceCA,
		LocalIdentity:   s.config.Identity,
		CurrentRevision: current.Revision,
	}, current, now); err != nil {
		return err
	}
	return s.checkLifetimesAndKey(ctx)
}

// authorizeBeforeOpen refuses what AuthorizeSetup refuses, without the record:
// Open replaces the record of another identity, so neither a refused caller nor a
// name that is not that of the identity key may get that far. AuthorizeSetup
// checks again after Open, with the record.
func (s *Service) authorizeBeforeOpen(ctx context.Context) error {
	if isNil(s.config.Policy) {
		return ErrAuthorizationUnavailable
	}
	if _, err := s.config.Policy.Authorize(ctx, AuthorizationIntent{
		Operation:     OperationCreateDeviceCA,
		LocalIdentity: s.config.Identity,
	}); err != nil {
		return fmt.Errorf("authorize %s: %w", OperationCreateDeviceCA, err)
	}
	return s.checkLifetimesAndKey(ctx)
}

// checkLifetimesAndKey checks that every lifetime is set and that this service's
// identity is that of the machine's identity key.
func (s *Service) checkLifetimesAndKey(ctx context.Context) error {
	if err := s.config.MaximumCertificateLifetimes.check(); err != nil {
		return err
	}
	publicKey, err := rolePublicKey(
		ctx,
		s.config.KeyManager,
		armory.RoleDeviceIPNSIdentity,
		armory.PurposeDeviceIPNSIdentity,
	)
	if err != nil {
		return err
	}
	return checkIdentityKey(publicKey, s.config.Identity)
}

// CreateDeviceCA returns the device root CA, the issuing CA below it and the
// machine's mTLS certificate. The key manager keeps the two CA certificates, and
// the record keeps the machine's. One that has passed two thirds of its life is
// renewed with the same key, the root before the issuing CA.
func (s *Service) CreateDeviceCA(ctx context.Context) (DeviceCertificates, error) {
	if err := s.AuthorizeSetup(ctx); err != nil {
		return DeviceCertificates{}, err
	}
	return s.createDeviceCA(ctx)
}

// createDeviceCA is CreateDeviceCA after AuthorizeSetup. A call that had to wait
// for another one returns the same answer.
func (s *Service) createDeviceCA(ctx context.Context) (DeviceCertificates, error) {
	created := s.created.Load()
	s.createMu.Lock()
	defer s.createMu.Unlock()
	if latest := s.created.Load(); latest != created {
		return *latest, nil
	}
	root, err := s.InitializeLocalCA(ctx)
	if err != nil {
		return DeviceCertificates{}, fmt.Errorf("device root CA: %w", err)
	}
	issuing, err := s.InitializeIssuingCA(ctx)
	if err != nil {
		return DeviceCertificates{}, fmt.Errorf("issuing CA: %w", err)
	}
	device, err := s.recordedDeviceCertificate(ctx, issuing)
	if err == nil && device == nil {
		device, err = s.IssueLocalMTLSCertificate(ctx)
	}
	if err != nil {
		return DeviceCertificates{}, fmt.Errorf("device certificate: %w", err)
	}
	certificates := DeviceCertificates{RootCA: root, IssuingCA: issuing, Device: device}
	s.created.Store(&certificates)
	return certificates, nil
}

// recordedDeviceCertificate returns the machine's certificate in the record, or nil
// if there is none for the identity key from the issuing CA's key, or if it is due
// for renewal. It does not ask the key manager.
func (s *Service) recordedDeviceCertificate(ctx context.Context, issuingDER []byte) ([]byte, error) {
	current, now, err := s.currentState(ctx)
	if err != nil {
		return nil, err
	}
	issuing, err := x509.ParseCertificate(issuingDER)
	if err != nil {
		return nil, fmt.Errorf("parse issuing CA: %w", err)
	}
	for _, record := range current.Certificates {
		certificate, err := x509.ParseCertificate(record.DER)
		if err != nil {
			return nil, fmt.Errorf("parse the recorded certificate: %w", err)
		}
		if record.Status == CertificateStatusActive &&
			checkIdentityKey(certificate.PublicKey, s.config.Identity) == nil &&
			certificate.CheckSignatureFrom(issuing) == nil &&
			!renewalDue(certificate, now) {
			return record.DER, nil
		}
	}
	return nil, nil
}

// Federate creates exactly one directed local-to-remote hub/spoke edge and a
// TPM-signed cross-certificate. No reverse, transitive, authorization, or route
// edge is inferred.
//
// Not built yet: the issuing CA below the device root CA. The cross-certificate
// is still requested from the root, and armory refuses that profile. The public
// snapshot (PublicStateView) has no field for the issuing CA's certificate,
// without which a reader cannot check the machine's certificate.
func (s *Service) Federate(
	ctx context.Context,
	state tls.ConnectionState,
	remoteTrustDomain string,
) (FederationRecord, error) {
	s.issueMu.Lock()
	defer s.issueMu.Unlock()
	if _, err := TrustDomainFromIPNS(remoteTrustDomain); err != nil {
		return FederationRecord{}, err
	}
	if remoteTrustDomain == s.config.Identity.TrustDomain {
		return FederationRecord{}, errors.New("federation self-edge is prohibited")
	}
	peer, current, now, err := s.authorizedInput(
		ctx,
		state,
		OperationFederate,
		"",
		"",
		remoteTrustDomain,
	)
	if err != nil {
		return FederationRecord{}, err
	}
	if _, err := requireAuthorizedPrincipal(current, peer, true); err != nil {
		return FederationRecord{}, err
	}
	if len(current.PendingCertificates) != 0 {
		return FederationRecord{}, errors.New(
			"uncertain certificate issuance requires recovery",
		)
	}
	if len(current.ActiveCACertificate) == 0 {
		return FederationRecord{}, errors.New("device-local CA is not initialized")
	}
	if isNil(s.config.PublicSnapshotBuilder) {
		return FederationRecord{}, ErrPublicationSchemaUnavailable
	}
	if isNil(s.config.KeyManager) {
		return FederationRecord{}, errors.New(
			"TPM-backed certificate key manager is unavailable",
		)
	}
	grant, err := s.callPolicy(ctx, AuthorizationIntent{
		Operation:         OperationFederate,
		Peer:              peer,
		LocalIdentity:     s.config.Identity,
		RemoteTrustDomain: remoteTrustDomain,
		CurrentRevision:   current.Revision,
	}, current, now)
	if err != nil {
		return FederationRecord{}, err
	}
	if !complementaryFederationRoles(
		grant.LocalFederationRole,
		grant.RemoteFederationRole,
	) {
		return FederationRecord{}, errors.New(
			"federation policy did not authorize explicit hub-and-spoke roles",
		)
	}
	if err := s.validateCertificateGrant(grant, OperationFederate, now); err != nil {
		return FederationRecord{}, err
	}
	if isNil(s.config.FederationMaterial) {
		return FederationRecord{}, errors.New(
			"federation public material provider is unavailable",
		)
	}
	material, err := s.config.FederationMaterial.Fetch(
		ctx,
		s.config.Identity,
		remoteTrustDomain,
		peer,
	)
	if err != nil {
		return FederationRecord{}, fmt.Errorf("fetch federation material: %w", err)
	}
	if material.SourceGeneration == 0 ||
		material.SourceGeneration != grant.SourceGeneration {
		return FederationRecord{}, ErrStaleGeneration
	}
	if existing, exists := current.Federations[remoteTrustDomain]; exists &&
		material.SourceGeneration <= existing.SourceGeneration {
		return FederationRecord{}, ErrStaleGeneration
	}
	remoteCADER := slices.Clone(material.RemoteCACertificateDER)
	remoteCA, err := x509.ParseCertificate(remoteCADER)
	if err != nil {
		return FederationRecord{}, fmt.Errorf("parse remote federation CA: %w", err)
	}
	if err := validateCACertificate(remoteCADER); err != nil {
		return FederationRecord{}, err
	}
	if remoteCA.Subject.CommonName != remoteTrustDomain {
		return FederationRecord{}, errors.New(
			"remote federation CA is bound to a different trust domain",
		)
	}
	parent, err := x509.ParseCertificate(current.ActiveCACertificate)
	if err != nil {
		return FederationRecord{}, fmt.Errorf("parse local federation CA: %w", err)
	}
	remotePublicKeyDER, err := x509.MarshalPKIXPublicKey(remoteCA.PublicKey)
	if err != nil {
		return FederationRecord{}, fmt.Errorf("marshal remote federation CA public key: %w", err)
	}
	pending, err := s.reserveCertificate(
		current,
		grant,
		OperationFederate,
		"",
		remoteTrustDomain,
		s.config.Identity.SPIFFEID,
		remotePublicKeyDER,
		now,
	)
	if err != nil {
		return FederationRecord{}, err
	}
	serial, _ := new(big.Int).SetString(pending.Serial, 10)
	crossCertificate, err := issueCrossCertificate(
		ctx,
		s.config.KeyManager,
		parent,
		remoteCA,
		serial,
		pending.NotBefore,
		pending.NotAfter,
	)
	if err != nil {
		return FederationRecord{}, s.burnPending(
			context.WithoutCancel(ctx),
			pending.ID,
			err,
		)
	}
	record := FederationRecord{
		SourceDomain:           s.config.Identity.TrustDomain,
		TargetDomain:           remoteTrustDomain,
		LocalRole:              grant.LocalFederationRole,
		RemoteRole:             grant.RemoteFederationRole,
		SourceGeneration:       material.SourceGeneration,
		RemoteCACertificate:    remoteCADER,
		CrossCertificate:       slices.Clone(crossCertificate),
		CrossCertificateID:     certificateID(crossCertificate),
		CrossCertificateSerial: pending.Serial,
		EstablishedAt:          now,
		UpdatedAt:              now,
	}
	bookkeepingCtx := context.WithoutCancel(ctx)
	err = s.finalizePending(
		bookkeepingCtx,
		pending.ID,
		func(next *Snapshot, _ PendingCertificate, completedAt time.Time) error {
			if existing, exists := next.Federations[remoteTrustDomain]; exists {
				if material.SourceGeneration <= existing.SourceGeneration {
					return ErrStaleGeneration
				}
				next.Revocations[existing.CrossCertificateID] = RevocationRecord{
					CertificateID:  existing.CrossCertificateID,
					Serial:         existing.CrossCertificateSerial,
					Kind:           RevocationKindCross,
					CertificateDER: slices.Clone(existing.CrossCertificate),
					RevokedAt:      completedAt,
				}
				record.EstablishedAt = existing.EstablishedAt
			}
			record.UpdatedAt = completedAt
			next.Federations[remoteTrustDomain] = record
			next.Bundles[remoteTrustDomain] = TrustBundleRecord{
				TrustDomain: remoteTrustDomain,
				Generation:  material.SourceGeneration,
				CACertificates: [][]byte{
					slices.Clone(remoteCADER),
				},
				UpdatedAt: completedAt,
			}
			return nil
		},
	)
	if err != nil {
		return FederationRecord{}, s.burnPending(bookkeepingCtx, pending.ID, err)
	}
	return record, nil
}

// RevokeCertificate enforces local revocation before its outbox is drained.
func (s *Service) RevokeCertificate(
	ctx context.Context,
	state tls.ConnectionState,
	certificateID string,
) error {
	peer, current, now, err := s.authorizedInput(
		ctx,
		state,
		OperationRevokeCertificate,
		"",
		"",
		"",
	)
	if err != nil {
		return err
	}
	if _, err := requireAuthorizedPrincipal(current, peer, true); err != nil {
		return err
	}
	certificate, exists := current.Certificates[certificateID]
	if !exists || certificate.Status != CertificateStatusActive {
		return ErrNotAuthorized
	}
	grant, err := s.callPolicy(ctx, AuthorizationIntent{
		Operation:       OperationRevokeCertificate,
		Peer:            peer,
		LocalIdentity:   s.config.Identity,
		CertificateID:   certificateID,
		CurrentRevision: current.Revision,
	}, current, now)
	if err != nil {
		return err
	}
	next := cloneSnapshot(current)
	next.Revision++
	certificate.Status = CertificateStatusRevoked
	certificate.RevokedAt = now
	next.Certificates[certificateID] = certificate
	next.Revocations[certificateID] = RevocationRecord{
		CertificateID:  certificateID,
		Serial:         certificate.Serial,
		Kind:           RevocationKindMTLS,
		CertificateDER: slices.Clone(certificate.DER),
		RevokedAt:      now,
	}
	recordAppliedGrant(&next, grant, OperationRevokeCertificate, now)
	if err := s.attachPublicOutbox(ctx, &next, now); err != nil {
		return err
	}
	return s.commitCandidate(current.Revision, next)
}

// DrainOutbox publishes pending immutable snapshots serially. A publisher
// failure leaves the item durable; a post-publish commit failure causes replay
// of the same ID and digest, which Publisher must handle idempotently.
func (s *Service) DrainOutbox(ctx context.Context) error {
	if ctx == nil {
		return errors.New("publication context is required")
	}
	if isNil(s.config.Publisher) {
		return ErrPublicationUnavailable
	}
	s.publishMu.Lock()
	defer s.publishMu.Unlock()

	for {
		current, _, err := s.currentState(ctx)
		if err != nil {
			return err
		}
		if len(current.Outbox) == 0 {
			return nil
		}
		ids := make([]string, 0, len(current.Outbox))
		for id := range current.Outbox {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(left, right int) bool {
			leftPublication := current.Outbox[ids[left]]
			rightPublication := current.Outbox[ids[right]]
			if leftPublication.StateRevision != rightPublication.StateRevision {
				return leftPublication.StateRevision < rightPublication.StateRevision
			}
			return ids[left] < ids[right]
		})
		publication := current.Outbox[ids[0]].Clone()
		receipt, err := s.config.Publisher.Publish(ctx, publication.Clone())
		if err != nil {
			return fmt.Errorf("publish public trust state %q: %w", publication.ID, err)
		}
		if err := validatePublicationReceipt(
			receipt,
			publication,
			current.LastIPNSSequence,
		); err != nil {
			return fmt.Errorf("validate public trust-state receipt: %w", err)
		}
		next := cloneSnapshot(current)
		next.Revision++
		delete(next.Outbox, publication.ID)
		if len(next.Published) >= maximumPublishedItems {
			pruneOldestPublished(next.Published)
		}
		next.Published[publication.ID] = PublishedRecord{
			Digest:       publication.Digest,
			RootCID:      receipt.RootCID,
			IPNSSequence: receipt.IPNSSequence,
			CompletedAt:  s.config.Clock.Now().UTC(),
		}
		next.LastIPNSSequence = receipt.IPNSSequence
		next.LastPublishedRoot = receipt.RootCID
		if err := s.commitCandidate(current.Revision, next); err != nil {
			return err
		}
	}
}

func pruneOldestPublished(records map[string]PublishedRecord) {
	var (
		oldestID       string
		oldestSequence uint64
	)
	for id, record := range records {
		if oldestID == "" || record.IPNSSequence < oldestSequence {
			oldestID = id
			oldestSequence = record.IPNSSequence
		}
	}
	if oldestID != "" {
		delete(records, oldestID)
	}
}

func (s *Service) authorizedInput(
	ctx context.Context,
	state tls.ConnectionState,
	_ Operation,
	_ string,
	_ string,
	_ string,
) (VerifiedMTLSPeer, Snapshot, time.Time, error) {
	current, now, err := s.currentState(ctx)
	if err != nil {
		return VerifiedMTLSPeer{}, Snapshot{}, time.Time{}, err
	}
	peer, err := VerifyMutualTLSPeer(state)
	if err != nil {
		return VerifiedMTLSPeer{}, Snapshot{}, time.Time{}, err
	}
	return peer, current, now, nil
}

func (s *Service) currentState(
	ctx context.Context,
) (Snapshot, time.Time, error) {
	if ctx == nil {
		return Snapshot{}, time.Time{}, errors.New("trust operation context is required")
	}
	if err := ctx.Err(); err != nil {
		return Snapshot{}, time.Time{}, err
	}
	now := s.config.Clock.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.opened {
		return Snapshot{}, time.Time{}, errors.New("trust service is not open")
	}
	return cloneSnapshot(s.snapshot), now, nil
}

func (s *Service) callPolicy(
	ctx context.Context,
	intent AuthorizationIntent,
	current Snapshot,
	now time.Time,
) (AuthorizationGrant, error) {
	if isNil(s.config.Policy) {
		return AuthorizationGrant{}, ErrAuthorizationUnavailable
	}
	grant, err := s.config.Policy.Authorize(ctx, intent)
	if err != nil {
		return AuthorizationGrant{}, fmt.Errorf("authorize %s: %w", intent.Operation, err)
	}
	if err := validateGrant(
		grant,
		current.Revision,
		now,
		s.config.MaximumGrantLifetime,
	); err != nil {
		return AuthorizationGrant{}, err
	}
	digest := grantDigest(grant.GrantID)
	if _, replay := current.AppliedGrants[digest]; replay {
		return AuthorizationGrant{}, ErrReplay
	}
	return grant, nil
}

func (s *Service) validateCertificateGrant(
	grant AuthorizationGrant,
	operation Operation,
	now time.Time,
) error {
	maximum, err := s.maximumCertificateLifetime(operation)
	if err != nil {
		return err
	}
	if grant.CertificateNotBefore.IsZero() ||
		grant.CertificateNotAfter.IsZero() ||
		!grant.CertificateNotAfter.After(grant.CertificateNotBefore) ||
		!grant.CertificateNotAfter.After(now) {
		return errors.New("certificate grant validity is invalid")
	}
	if grant.CertificateNotAfter.Sub(grant.CertificateNotBefore) > maximum {
		return errors.New("certificate grant exceeds the configured lifetime")
	}
	return nil
}

func (s *Service) maximumCertificateLifetime(operation Operation) (time.Duration, error) {
	if operation == OperationFederate {
		if s.config.MaximumCrossCertificateLifetime <= 0 {
			return 0, fmt.Errorf("%w: cross-certificate", ErrCertificateLifetimeUnset)
		}
		return s.config.MaximumCrossCertificateLifetime, nil
	}
	if err := s.config.MaximumCertificateLifetimes.check(); err != nil {
		return 0, err
	}
	return s.config.MaximumCertificateLifetimes.of(operation), nil
}

func (s *Service) reserveCertificate(
	current Snapshot,
	grant AuthorizationGrant,
	operation Operation,
	relationshipID string,
	remoteTrustDomain string,
	spiffeID string,
	subjectPublicKeyDER []byte,
	now time.Time,
) (PendingCertificate, error) {
	if current.NextSerial == ^uint64(0) {
		return PendingCertificate{}, errors.New("certificate serial space is exhausted")
	}
	pending := PendingCertificate{
		ID:                  grantDigest(grant.GrantID),
		GrantDigest:         grantDigest(grant.GrantID),
		Operation:           operation,
		RelationshipID:      relationshipID,
		RemoteTrustDomain:   remoteTrustDomain,
		SPIFFEID:            spiffeID,
		Serial:              new(big.Int).SetUint64(current.NextSerial).String(),
		SubjectPublicKeyDER: slices.Clone(subjectPublicKeyDER),
		NotBefore:           grant.CertificateNotBefore.UTC(),
		NotAfter:            grant.CertificateNotAfter.UTC(),
		CreatedAt:           now,
	}
	next := cloneSnapshot(current)
	next.Revision++
	next.NextSerial++
	next.PendingCertificates[pending.ID] = pending
	// Every certificate applies a grant. One that has expired is
	// refused for that, so its record is not needed any more.
	maps.DeleteFunc(next.AppliedGrants, func(_ string, old AppliedGrant) bool {
		switch old.Operation {
		case OperationInitializeCA,
			OperationInitializeIssuingCA,
			OperationIssueMTLSCertificate,
			OperationIssueMeshCA,
			OperationIssueDeviceCertificate:
			return now.After(old.AppliedAt.Add(s.config.MaximumGrantLifetime))
		default:
			return false
		}
	})
	recordAppliedGrant(&next, grant, operation, now)
	if err := s.commitCandidate(current.Revision, next); err != nil {
		return PendingCertificate{}, err
	}
	return pending, nil
}

func (s *Service) finalizePending(
	ctx context.Context,
	pendingID string,
	apply func(*Snapshot, PendingCertificate, time.Time) error,
) error {
	if apply == nil {
		return errors.New("certificate finalizer is required")
	}
	for attempt := 0; attempt < 8; attempt++ {
		current, now, err := s.currentState(ctx)
		if err != nil {
			return err
		}
		pending, exists := current.PendingCertificates[pendingID]
		if !exists {
			return errors.New("reserved certificate intent is unavailable")
		}
		next := cloneSnapshot(current)
		next.Revision++
		delete(next.PendingCertificates, pendingID)
		if err := apply(&next, pending, now); err != nil {
			return err
		}
		if err := s.attachOutboxWithBuilder(ctx, &next, now); err != nil {
			return err
		}
		err = s.commitCandidate(current.Revision, next)
		if err == nil {
			return nil
		}
		if !errors.Is(err, ErrRevisionConflict) {
			return err
		}
	}
	return ErrRevisionConflict
}

// burnSerial records a serial whose certificate may or may not exist. The record
// outlives every start, so it keeps only the newest ones: a full record would let
// admiralty make no certificate any more.
func burnSerial(next *Snapshot, serial string, now time.Time) {
	next.BurnedSerials[serial] = now
	for len(next.BurnedSerials) > maximumCertificates {
		var oldest string
		for other, burned := range next.BurnedSerials {
			if other != serial && (oldest == "" || burned.Before(next.BurnedSerials[oldest])) {
				oldest = other
			}
		}
		delete(next.BurnedSerials, oldest)
	}
}

func (s *Service) burnPending(
	ctx context.Context,
	pendingID string,
	operationErr error,
) error {
	for attempt := 0; attempt < 8; attempt++ {
		current, now, err := s.currentState(ctx)
		if err != nil {
			return errors.Join(operationErr, err)
		}
		pending, exists := current.PendingCertificates[pendingID]
		if !exists {
			return operationErr
		}
		next := cloneSnapshot(current)
		next.Revision++
		delete(next.PendingCertificates, pendingID)
		burnSerial(&next, pending.Serial, now)
		if err := s.attachOutboxWithBuilder(ctx, &next, now); err != nil {
			return errors.Join(operationErr, err)
		}
		err = s.commitCandidate(current.Revision, next)
		if err == nil {
			return operationErr
		}
		if !errors.Is(err, ErrRevisionConflict) {
			return errors.Join(operationErr, err)
		}
	}
	return errors.Join(operationErr, ErrRevisionConflict)
}

// attachOutboxWithBuilder queues the public snapshot after an adoption or a new
// certificate. Without a builder nothing is queued: the caller has the answer, and
// every later public snapshot contains it.
func (s *Service) attachOutboxWithBuilder(
	ctx context.Context,
	next *Snapshot,
	now time.Time,
) error {
	if isNil(s.config.PublicSnapshotBuilder) {
		return nil
	}
	return s.attachPublicOutbox(ctx, next, now)
}

func (s *Service) attachPublicOutbox(
	ctx context.Context,
	next *Snapshot,
	now time.Time,
) error {
	if isNil(s.config.PublicSnapshotBuilder) {
		return ErrPublicationSchemaUnavailable
	}
	view, err := publicStateView(*next)
	if err != nil {
		return err
	}
	documents, err := s.config.PublicSnapshotBuilder.Build(ctx, view)
	if err != nil {
		return fmt.Errorf("build public trust-state snapshot: %w", err)
	}
	publication, err := newPublication(
		s.config.Identity,
		next.Revision,
		documents,
		now,
	)
	if err != nil {
		return err
	}
	if _, exists := next.Published[publication.ID]; exists {
		return ErrReplay
	}
	// Every item is a complete immutable snapshot, so the newest local
	// transaction safely supersedes older pending snapshots. This keeps WAN or
	// DHT failure from exhausting a bound and blocking local revocation.
	next.Outbox = make(map[string]Publication, 1)
	next.Outbox[publication.ID] = publication
	return nil
}

func (s *Service) commitCandidate(
	expectedRevision uint64,
	next Snapshot,
) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.opened {
		return errors.New("trust service is not open")
	}
	if s.snapshot.Revision != expectedRevision {
		return errors.Join(ErrRevisionConflict, s.reloadSnapshotLocked())
	}
	if err := s.config.Store.Commit(expectedRevision, next); err != nil {
		reloadErr := s.reloadSnapshotLocked()
		if errors.Is(err, ErrRevisionConflict) && reloadErr != nil {
			return errors.Join(err, reloadErr)
		}
		return err
	}
	s.snapshot = cloneSnapshot(next)
	return nil
}

func (s *Service) reloadSnapshotLocked() error {
	reloaded, err := s.config.Store.Load()
	if err != nil {
		return fmt.Errorf("reload durable trust state: %w", err)
	}
	if err := validateSnapshot(reloaded); err != nil {
		return fmt.Errorf("validate reloaded durable trust state: %w", err)
	}
	if reloaded.Revision == 0 ||
		reloaded.Identity != s.config.Identity ||
		reloaded.Revision < s.snapshot.Revision {
		return errors.New("reloaded durable trust state is inconsistent")
	}
	s.snapshot = cloneSnapshot(reloaded)
	return nil
}

func applyAdoption(
	next *Snapshot,
	peer VerifiedMTLSPeer,
	grant AuthorizationGrant,
	now time.Time,
) (RelationshipRecord, error) {
	if grant.OwnershipRole != OwnershipRoleOwner &&
		grant.OwnershipRole != OwnershipRoleBackupAdmin {
		return RelationshipRecord{}, errors.New("authorization grant has an invalid ownership role")
	}
	if grant.RelationshipPhase != RelationshipPhaseProvisional &&
		grant.RelationshipPhase != RelationshipPhaseAuthorized {
		return RelationshipRecord{}, errors.New("authorization grant has an invalid adoption phase")
	}
	peerIdentity := peer.Identity()
	if grant.RelatedRelationship != "" {
		relationship, exists := next.Relationships[grant.RelatedRelationship]
		if !exists ||
			relationship.Phase != RelationshipPhaseProvisional ||
			relationship.PrincipalSPIFFEID != peerIdentity.SPIFFEID ||
			relationship.Role != grant.OwnershipRole ||
			grant.RelationshipPhase != RelationshipPhaseAuthorized {
			return RelationshipRecord{}, errors.New("provisional authorization transition is invalid")
		}
		relationship.Phase = RelationshipPhaseAuthorized
		relationship.Generation++
		relationship.UpdatedAt = now
		next.Relationships[relationship.ID] = relationship
		return relationship, nil
	}
	for _, relationship := range next.Relationships {
		if relationship.Phase != RelationshipPhaseRevoked &&
			relationship.PrincipalSPIFFEID == peerIdentity.SPIFFEID {
			return RelationshipRecord{}, errors.New("principal already has an active relationship")
		}
	}
	hasActiveOwner, hasAuthorizedOwner := ownerState(next.Relationships)
	switch {
	case grant.RelationshipPhase == RelationshipPhaseProvisional:
		if grant.OwnershipRole != OwnershipRoleOwner || hasActiveOwner {
			return RelationshipRecord{}, errors.New("provisional relationship must be the sole owner")
		}
	case grant.OwnershipRole == OwnershipRoleOwner:
		if hasActiveOwner {
			return RelationshipRecord{}, fmt.Errorf("%w: this machine has another owner", ErrNotAuthorized)
		}
	case grant.OwnershipRole == OwnershipRoleBackupAdmin:
		if !hasAuthorizedOwner {
			return RelationshipRecord{}, errors.New(
				"backup administrator requires an authorized owner",
			)
		}
	}
	id := relationshipID(
		grant.GrantID,
		next.Identity.PeerID,
		peerIdentity.SPIFFEID,
	)
	relationship := RelationshipRecord{
		ID:                id,
		TargetPeerID:      next.Identity.PeerID,
		PrincipalSPIFFEID: peerIdentity.SPIFFEID,
		Role:              grant.OwnershipRole,
		Phase:             grant.RelationshipPhase,
		Generation:        1,
		EstablishedAt:     now,
		UpdatedAt:         now,
	}
	next.Relationships[id] = relationship
	return relationship, nil
}

func ownerState(
	relationships map[string]RelationshipRecord,
) (bool, bool) {
	var active, authorized bool
	for _, relationship := range relationships {
		if relationship.Role != OwnershipRoleOwner ||
			relationship.Phase == RelationshipPhaseRevoked {
			continue
		}
		active = true
		if relationship.Phase == RelationshipPhaseAuthorized {
			authorized = true
		}
	}
	return active, authorized
}

// ownerIn returns the SPIFFE ID of the machine's owner, or "" if it has none.
func ownerIn(snapshot Snapshot) string {
	for _, relationship := range snapshot.Relationships {
		if relationship.Role == OwnershipRoleOwner &&
			relationship.Phase == RelationshipPhaseAuthorized {
			return relationship.PrincipalSPIFFEID
		}
	}
	return ""
}

// requireAuthorizedPrincipal finds the relationship of the peer by its SPIFFE ID,
// which is made from its key. So it does not matter that the peer renews its
// certificate.
func requireAuthorizedPrincipal(
	snapshot Snapshot,
	peer VerifiedMTLSPeer,
	requireOwner bool,
) (RelationshipRecord, error) {
	for _, relationship := range snapshot.Relationships {
		if relationship.PrincipalSPIFFEID != peer.Identity().SPIFFEID ||
			relationship.Phase != RelationshipPhaseAuthorized {
			continue
		}
		if requireOwner && relationship.Role != OwnershipRoleOwner {
			return RelationshipRecord{}, ErrNotAuthorized
		}
		return relationship, nil
	}
	return RelationshipRecord{}, ErrNotAuthorized
}

func recordAppliedGrant(
	snapshot *Snapshot,
	grant AuthorizationGrant,
	operation Operation,
	now time.Time,
) {
	digest := grantDigest(grant.GrantID)
	snapshot.AppliedGrants[digest] = AppliedGrant{
		Digest:    digest,
		Operation: operation,
		AppliedAt: now,
	}
}

func grantDigest(grantID string) string {
	digest := sha256.Sum256(append([]byte(grantDigestDomain), []byte(grantID)...))
	return hex.EncodeToString(digest[:])
}

func relationshipID(grantID, peerID, principalSPIFFEID string) string {
	digest := sha256.New()
	_, _ = digest.Write([]byte(relationshipDigestDomain))
	writeDigestField(digest, []byte(grantID))
	writeDigestField(digest, []byte(peerID))
	writeDigestField(digest, []byte(principalSPIFFEID))
	return hex.EncodeToString(digest.Sum(nil))
}

func publicStateView(snapshot Snapshot) (PublicStateView, error) {
	view := PublicStateView{
		Revision:               snapshot.Revision,
		LocalIdentity:          snapshot.Identity,
		ActiveCACertificateDER: slices.Clone(snapshot.ActiveCACertificate),
		Certificates:           make([]PublicCertificate, 0, len(snapshot.Certificates)),
		Revocations:            make([]PublicRevocation, 0, len(snapshot.Revocations)+len(snapshot.BurnedSerials)),
		Federations:            make([]PublicFederation, 0, len(snapshot.Federations)),
	}
	for _, certificate := range snapshot.Certificates {
		view.Certificates = append(view.Certificates, PublicCertificate{
			ID:        certificate.ID,
			SPIFFEID:  certificate.SPIFFEID,
			Serial:    certificate.Serial,
			DER:       slices.Clone(certificate.DER),
			NotBefore: certificate.NotBefore,
			NotAfter:  certificate.NotAfter,
			Status:    certificate.Status,
		})
	}
	statusIDs := make(map[string]struct{}, len(snapshot.Revocations)+len(snapshot.BurnedSerials))
	for _, revocation := range snapshot.Revocations {
		if _, duplicate := statusIDs[revocation.CertificateID]; duplicate {
			return PublicStateView{}, errors.New("public revocation status ID is reused")
		}
		statusIDs[revocation.CertificateID] = struct{}{}
		view.Revocations = append(view.Revocations, PublicRevocation{
			StatusID:       revocation.CertificateID,
			CertificateID:  revocation.CertificateID,
			Serial:         revocation.Serial,
			Kind:           revocation.Kind,
			CertificateDER: slices.Clone(revocation.CertificateDER),
			RevokedAt:      revocation.RevokedAt,
		})
	}
	for serial, revokedAt := range snapshot.BurnedSerials {
		statusID := uncertainRevocationID(snapshot.Identity.TrustDomain, serial)
		if _, duplicate := statusIDs[statusID]; duplicate {
			return PublicStateView{}, errors.New("public revocation status ID is reused")
		}
		statusIDs[statusID] = struct{}{}
		view.Revocations = append(view.Revocations, PublicRevocation{
			StatusID:  statusID,
			Serial:    serial,
			Kind:      RevocationKindUncertain,
			RevokedAt: revokedAt,
		})
	}
	for _, federation := range snapshot.Federations {
		view.Federations = append(view.Federations, PublicFederation{
			SourceDomain:           federation.SourceDomain,
			TargetDomain:           federation.TargetDomain,
			SourceGeneration:       federation.SourceGeneration,
			RemoteCACertificateDER: slices.Clone(federation.RemoteCACertificate),
			CrossCertificateDER:    slices.Clone(federation.CrossCertificate),
			EstablishedAt:          federation.EstablishedAt,
		})
	}
	sort.Slice(view.Certificates, func(left, right int) bool {
		return view.Certificates[left].ID < view.Certificates[right].ID
	})
	sort.Slice(view.Revocations, func(left, right int) bool {
		return view.Revocations[left].StatusID <
			view.Revocations[right].StatusID
	})
	sort.Slice(view.Federations, func(left, right int) bool {
		return view.Federations[left].TargetDomain <
			view.Federations[right].TargetDomain
	})
	return view, nil
}

func uncertainRevocationID(trustDomain, serial string) string {
	digest := sha256.New()
	_, _ = digest.Write([]byte(uncertainRevocationDigestDomain))
	writeDigestField(digest, []byte(trustDomain))
	writeDigestField(digest, []byte(serial))
	return hex.EncodeToString(digest.Sum(nil))
}

// randomFirstSerial returns a positive serial that leaves at least 2^63 more
// to count through.
func randomFirstSerial() uint64 {
	var random [8]byte
	_, _ = rand.Read(random[:]) // never returns an error
	return binary.BigEndian.Uint64(random[:])>>1 + 1
}

func isNil(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan,
		reflect.Func,
		reflect.Interface,
		reflect.Map,
		reflect.Pointer,
		reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}
