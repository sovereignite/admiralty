// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package admiralty

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/sovereignite/signal/v1"
)

// TrustServer implements the sovereignite.v1.Trust gRPC service by delegating
// to the trust domain Service. CreateDeviceCA is for the setup process on this
// machine. Every other RPC extracts the mTLS peer from the gRPC transport
// credentials and forwards it to the domain layer. AdoptDevice alone is also
// reachable over the network, after the first CreateDeviceCA call.
type TrustServer struct {
	pb.UnimplementedTrustServer

	open   func(context.Context, DeviceIdentity) (*Service, error)
	listen func() (net.Listener, error)

	mu           sync.Mutex
	service      *Service
	adoption     *grpc.Server
	adoptionPort uint32
}

// NewTrustServer wraps a pre-configured trust Service for gRPC exposure.
func NewTrustServer(svc *Service) *TrustServer {
	return &TrustServer{service: svc}
}

// NewTrustServerForSetup returns a server that opens the trust service for the
// identity in the first CreateDeviceCA call, and then the TCP listener on which
// the network reaches AdoptDevice.
func NewTrustServerForSetup(
	open func(context.Context, DeviceIdentity) (*Service, error),
	listen func() (net.Listener, error),
) *TrustServer {
	return &TrustServer{open: open, listen: listen}
}

// CreateDeviceCA returns the device root CA, the issuing CA below it and the
// machine's own certificate, and creates the ones that do not exist. It also
// returns the port of AdoptDevice.
func (s *TrustServer) CreateDeviceCA(
	ctx context.Context,
	req *pb.CreateDeviceCARequest,
) (*pb.CreateDeviceCAResponse, error) {
	identity, err := DeriveDeviceIdentity(req.GetIpnsName(), req.GetPeerId())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	service, err := s.serviceFor(ctx, identity)
	if err != nil {
		return nil, err
	}
	certificates, err := service.createDeviceCA(ctx)
	if err != nil {
		return nil, translateError(err)
	}
	port, err := s.serveAdoption(service)
	if err != nil {
		return nil, translateError(err)
	}
	relationships, err := service.GetTrustRelationships()
	if err != nil {
		return nil, translateError(err)
	}
	adoptionState := pb.AdoptionState_ADOPTION_STATE_UNADOPTED
	if len(relationships) != 0 {
		adoptionState = pb.AdoptionState_ADOPTION_STATE_ADOPTED
	}
	return &pb.CreateDeviceCAResponse{
		CaCertificateDer:        certificates.RootCA,
		DeviceCertificateDer:    certificates.Device,
		AdoptionState:           adoptionState,
		AdoptionPort:            port,
		IssuingCaCertificateDer: certificates.IssuingCA,
	}, nil
}

// serviceFor authorizes the caller of CreateDeviceCA and returns the service for
// the identity in the request. The first authorized call opens it.
func (s *TrustServer) serviceFor(
	ctx context.Context,
	identity DeviceIdentity,
) (*Service, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	service := s.service
	if service == nil {
		var err error
		service, err = s.open(ctx, identity)
		if err != nil {
			return nil, translateError(err)
		}
	}
	// A refused caller neither sets this machine's identity nor learns it.
	if err := service.AuthorizeSetup(ctx); err != nil {
		return nil, translateError(err)
	}
	if service.config.Identity != identity {
		return nil, status.Errorf(
			codes.FailedPrecondition,
			"this machine already is %s",
			service.config.Identity.PeerID,
		)
	}
	s.service = service
	return service, nil
}

func (s *TrustServer) opened() (*Service, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.service == nil {
		return nil, status.Error(codes.FailedPrecondition, "the device CA has not been created")
	}
	return s.service, nil
}

// AdoptDevice accepts an mTLS-authenticated adoption request and creates or
// transitions a trust relationship.
func (s *TrustServer) AdoptDevice(
	ctx context.Context,
	req *pb.AdoptDeviceRequest,
) (*pb.AdoptDeviceResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	peerID := req.GetPeerId()
	if peerID == "" {
		return nil, status.Error(codes.InvalidArgument, "peer_id is required")
	}
	state, err := tlsConnectionState(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	service, err := s.opened()
	if err != nil {
		return nil, err
	}
	record, err := service.AdoptDevice(ctx, state, peerID)
	if err != nil {
		return nil, translateError(err)
	}
	return &pb.AdoptDeviceResponse{
		State:        pb.AdoptionState_ADOPTION_STATE_ADOPTED,
		Relationship: relationshipToProto(record, service.config.Identity.TrustDomain),
	}, nil
}

// GetTrustRelationships returns every currently authorized relationship and
// federation edge to an adopted principal.
func (s *TrustServer) GetTrustRelationships(
	ctx context.Context,
	_ *emptypb.Empty,
) (*pb.TrustRelationshipsResponse, error) {
	state, err := tlsConnectionState(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	service, err := s.opened()
	if err != nil {
		return nil, err
	}
	relationships, federations, err := service.ListTrustRelationships(ctx, state)
	if err != nil {
		return nil, translateError(err)
	}
	protoRelationships := make([]*pb.TrustRelationship, 0, len(relationships))
	for _, r := range relationships {
		protoRelationships = append(
			protoRelationships,
			relationshipToProto(r, service.config.Identity.TrustDomain),
		)
	}
	protoFederations := make([]*pb.Federation, 0, len(federations))
	for _, f := range federations {
		protoFederations = append(protoFederations, federationToProto(f))
	}
	return &pb.TrustRelationshipsResponse{
		Relationships: protoRelationships,
		Federations:   protoFederations,
	}, nil
}

// RevokeTrust atomically revokes one relationship and every certificate bound
// to it.
func (s *TrustServer) RevokeTrust(
	ctx context.Context,
	req *pb.RevokeTrustRequest,
) (*emptypb.Empty, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	relationshipID := req.GetRelationshipId()
	if relationshipID == "" {
		return nil, status.Error(codes.InvalidArgument, "relationship_id is required")
	}
	state, err := tlsConnectionState(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	service, err := s.opened()
	if err != nil {
		return nil, err
	}
	if err := service.RevokeTrust(ctx, state, relationshipID); err != nil {
		return nil, translateError(err)
	}
	return &emptypb.Empty{}, nil
}

// Federate creates one directed local-to-remote hub/spoke federation edge.
func (s *TrustServer) Federate(
	ctx context.Context,
	req *pb.FederateRequest,
) (*pb.FederateResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	remoteTrustDomain := req.GetRemoteTrustDomain()
	if remoteTrustDomain == "" {
		return nil, status.Error(codes.InvalidArgument, "remote_trust_domain is required")
	}
	state, err := tlsConnectionState(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	service, err := s.opened()
	if err != nil {
		return nil, err
	}
	record, err := service.Federate(ctx, state, remoteTrustDomain)
	if err != nil {
		return nil, translateError(err)
	}
	return &pb.FederateResponse{
		Federation: federationToProto(record),
	}, nil
}

// tlsConnectionState extracts the verified mTLS connection state from the
// gRPC peer credentials. The transport layer must have been configured with
// TLS client certificate verification.
func tlsConnectionState(ctx context.Context) (tls.ConnectionState, error) {
	peerInfo, ok := peer.FromContext(ctx)
	if !ok {
		return tls.ConnectionState{}, errors.New("peer information is unavailable")
	}
	tlsInfo, ok := peerInfo.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return tls.ConnectionState{}, errors.New("mTLS transport credentials are required")
	}
	state := tlsInfo.State
	if !state.HandshakeComplete {
		return tls.ConnectionState{}, errors.New("mTLS handshake is incomplete")
	}
	if len(state.PeerCertificates) == 0 {
		return tls.ConnectionState{}, errors.New("mTLS client certificate is required")
	}
	return state, nil
}

func relationshipToProto(
	record RelationshipRecord,
	trustDomain string,
) *pb.TrustRelationship {
	return &pb.TrustRelationship{
		RelationshipId: record.ID,
		PeerId:         record.TargetPeerID,
		SpiffeId:       record.PrincipalSPIFFEID,
		TrustDomain:    trustDomain,
		EstablishedAt:  timeToProto(record.EstablishedAt),
	}
}

func federationToProto(record FederationRecord) *pb.Federation {
	return &pb.Federation{
		RemoteTrustDomain: record.TargetDomain,
		EstablishedAt:     timeToProto(record.EstablishedAt),
	}
}

func timeToProto(t time.Time) *timestamppb.Timestamp {
	if t.IsZero() {
		return nil
	}
	return timestamppb.New(t)
}

// translateError maps domain errors to canonical gRPC status codes. The mapping
// is intentionally conservative: every unmapped error becomes Internal, so that
// it does not look like the caller's mistake. That includes every error of
// armory, which names armory and the code it answered with.
func translateError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrNotAuthorized),
		errors.Is(err, ErrAuthorizationUnavailable):
		return status.Error(codes.PermissionDenied, err.Error())
	case errors.Is(err, ErrMismatchedPublicKey):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, ErrRevisionConflict):
		return status.Error(codes.Aborted, err.Error())
	case errors.Is(err, ErrReplay):
		return status.Error(codes.AlreadyExists, err.Error())
	case errors.Is(err, ErrStaleGeneration),
		errors.Is(err, ErrCertificateLifetimeUnset):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, ErrPublicationUnavailable),
		errors.Is(err, ErrPublicationSchemaUnavailable):
		return status.Error(codes.Unavailable, err.Error())
	default:
		return status.Error(codes.Internal, fmt.Sprintf("trust: %v", err))
	}
}
