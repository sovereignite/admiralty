// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package admiralty

import (
	"context"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/sovereignite/signal/network"
	pb "github.com/sovereignite/signal/v1"
)

// NewPort returns the old TCP port, which answers no call any more: the user's
// application calls sovereignite-setup, which calls AdoptDevice on the socket. A
// connection gets the certificates of the last CreateDeviceCA call, and fails before
// the first one. change is for tests, which call over the loopback interface.
func (s *TrustServer) NewPort(change ...func(*network.Config)) (*network.Port, error) {
	config := network.Config{
		Service: "admiralty",
		// Without a registered service every call is Unimplemented. Calls must not be
		// empty.
		Register: func(*grpc.Server) {},
		Calls:    []string{pb.Trust_AdoptDevice_FullMethodName},
		Certificate: network.MachineCertificate(
			func(context.Context) ([][]byte, error) { return s.machineCertificate() },
			s.signHandshake,
		),
		Owner: func(context.Context) (string, error) { return s.owner() },
	}
	for _, change := range change {
		change(&config)
	}
	return network.NewPort(config)
}

// GetMachineCertificate returns the machine's own certificate of the last
// CreateDeviceCA call and that of the issuing CA.
func (s *TrustServer) GetMachineCertificate(
	context.Context,
	*emptypb.Empty,
) (*pb.GetMachineCertificateResponse, error) {
	chain, err := s.machineCertificate()
	if err != nil {
		return nil, err
	}
	return &pb.GetMachineCertificateResponse{CertificateChainDer: chain}, nil
}

func (s *TrustServer) machineCertificate() ([][]byte, error) {
	service, err := s.opened()
	if err != nil {
		return nil, err
	}
	certificates := service.created.Load()
	if certificates == nil {
		return nil, status.Error(codes.FailedPrecondition, "the machine has no certificate yet")
	}
	return [][]byte{certificates.Device, certificates.IssuingCA}, nil
}

func (s *TrustServer) signHandshake(ctx context.Context, transcriptHash []byte) ([]byte, error) {
	service, err := s.opened()
	if err != nil {
		return nil, err
	}
	return service.config.KeyManager.SignHandshake(ctx, transcriptHash)
}

// GetOwner returns who owns the machine. It only reads admiralty's record, so it
// answers without armory and before the first CreateDeviceCA call.
func (s *TrustServer) GetOwner(context.Context, *emptypb.Empty) (*pb.GetOwnerResponse, error) {
	owner, err := s.owner()
	if err != nil {
		return nil, translateError(err)
	}
	return &pb.GetOwnerResponse{OwnerSpiffeId: owner}, nil
}

func (s *TrustServer) owner() (string, error) {
	snapshot, err := s.config.Store.Load()
	if err != nil {
		return "", err
	}
	return ownerIn(snapshot), nil
}
