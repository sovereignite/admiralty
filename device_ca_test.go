// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package admiralty

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	pb "github.com/sovereignite/signal/v1"
)

func TestCreateDeviceCACreatesOnceAndReturnsTheSameCertificates(t *testing.T) {
	local, localPrivate := testIdentity(t)
	manager := newSoftwareKeyManager(t, localPrivate)
	policy := AuthorizationPolicyFunc(func(
		_ context.Context,
		intent AuthorizationIntent,
	) (AuthorizationGrant, error) {
		switch intent.Operation {
		case OperationInitializeCA:
			return grantFor(intent, "create_device_ca_0001"), nil
		case OperationIssueMTLSCertificate:
			return grantFor(intent, "create_device_ca_0002"), nil
		case OperationInitializeIssuingCA:
			return grantFor(intent, "create_device_ca_0003"), nil
		default:
			return AuthorizationGrant{}, errors.New("unexpected operation")
		}
	})
	opens := 0
	server := NewTrustServerForSetup(func(
		_ context.Context,
		identity DeviceIdentity,
	) (*Service, error) {
		opens++
		service, _, _, _ := newTestService(t, identity, manager, policy, nil)
		return service, nil
	})
	if _, err := server.GetTrustRelationships(t.Context(), &emptypb.Empty{}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("GetTrustRelationships() before setup = %v, want FailedPrecondition", err)
	}

	request := &pb.CreateDeviceCARequest{IpnsName: local.CanonicalIPNS, PeerId: local.PeerID}
	first, err := server.CreateDeviceCA(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	if first.GetAdoptionState() != pb.AdoptionState_ADOPTION_STATE_UNADOPTED {
		t.Fatalf("adoption state = %v", first.GetAdoptionState())
	}
	ca, err := x509.ParseCertificate(first.GetCaCertificateDer())
	if err != nil {
		t.Fatal(err)
	}
	issuing, err := x509.ParseCertificate(first.GetIssuingCaCertificateDer())
	if err != nil {
		t.Fatal(err)
	}
	device, err := x509.ParseCertificate(first.GetDeviceCertificateDer())
	if err != nil {
		t.Fatal(err)
	}
	if err := issuing.CheckSignatureFrom(ca); err != nil {
		t.Fatal(err)
	}
	if err := device.CheckSignatureFrom(issuing); err != nil {
		t.Fatal(err)
	}
	if device.URIs[0].String() != local.SPIFFEID {
		t.Fatalf("device certificate is for %s", device.URIs[0])
	}

	second, err := server.CreateDeviceCA(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.GetCaCertificateDer(), second.GetCaCertificateDer()) ||
		!bytes.Equal(first.GetIssuingCaCertificateDer(), second.GetIssuingCaCertificateDer()) ||
		!bytes.Equal(first.GetDeviceCertificateDer(), second.GetDeviceCertificateDer()) {
		t.Fatal("the second call returned other certificates")
	}
	if opens != 1 || len(manager.requests) != 3 {
		t.Fatalf("opened %d times, issued %d certificates", opens, len(manager.requests))
	}

	other, _ := testIdentity(t)
	_, err = server.CreateDeviceCA(
		t.Context(),
		&pb.CreateDeviceCARequest{IpnsName: other.CanonicalIPNS, PeerId: other.PeerID},
	)
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("second identity = %v, want FailedPrecondition", err)
	}
}

func TestCreateDeviceCARejectsAnIdentityThatDoesNotMatch(t *testing.T) {
	local, _ := testIdentity(t)
	other, _ := testIdentity(t)
	server := NewTrustServerForSetup(func(context.Context, DeviceIdentity) (*Service, error) {
		t.Error("the trust service was opened")
		return nil, errors.New("unexpected")
	})
	_, err := server.CreateDeviceCA(
		t.Context(),
		&pb.CreateDeviceCARequest{IpnsName: local.CanonicalIPNS, PeerId: other.PeerID},
	)
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("CreateDeviceCA() = %v, want InvalidArgument", err)
	}
}
