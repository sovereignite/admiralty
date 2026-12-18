// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package admiralty

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"slices"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/sovereignite/signal/network"
	pb "github.com/sovereignite/signal/v1"
)

// deviceRequest is the PKCS #10 request of a device's key.
func deviceRequest(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	request, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func TestTheOwnersDeviceGetsAClientCertificate(t *testing.T) {
	machine := newNetworkMachine(t)
	created := machine.createDeviceCA(t)
	device, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	request := &pb.IssueDeviceCertificateRequest{CertificateRequestDer: deviceRequest(t, device)}

	if _, err := machine.setup.IssueDeviceCertificate(t.Context(), request); status.Code(err) != codes.FailedPrecondition {
		t.Errorf("IssueDeviceCertificate() without an owner = %v, want FailedPrecondition", err)
	}

	owner, _ := testIdentity(t)
	if _, err := machine.adopt(t, owner); err != nil {
		t.Fatal(err)
	}
	name, err := network.SPIFFEID(&device.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	issue := func() *x509.Certificate {
		t.Helper()
		answer, err := machine.setup.IssueDeviceCertificate(t.Context(), request)
		if err != nil {
			t.Fatalf("IssueDeviceCertificate() = %v", err)
		}
		chain := answer.GetCertificateChainDer()
		if len(chain) != 2 {
			t.Fatalf("the chain has %d certificates, want 2", len(chain))
		}
		if !bytes.Equal(chain[1], created.GetIssuingCaCertificateDer()) {
			t.Error("the second certificate is not the issuing CA's")
		}
		certificate, err := x509.ParseCertificate(chain[0])
		if err != nil {
			t.Fatal(err)
		}
		issuing, err := x509.ParseCertificate(chain[1])
		if err != nil {
			t.Fatal(err)
		}
		if err := certificate.CheckSignatureFrom(issuing); err != nil {
			t.Errorf("the issuing CA did not sign the device's certificate: %v", err)
		}
		if certificate.IsCA ||
			!slices.Equal(certificate.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) {
			t.Errorf("the device's certificate is not only for client authentication: CA %v, %v",
				certificate.IsCA, certificate.ExtKeyUsage)
		}
		if len(certificate.URIs) != 1 || certificate.URIs[0].String() != name {
			t.Errorf("the device's certificate names %v, want %s", certificate.URIs, name)
		}
		if !device.PublicKey.Equal(certificate.PublicKey) {
			t.Error("the device's certificate is for another key")
		}
		if lifetime := certificate.NotAfter.Sub(certificate.NotBefore); lifetime != testLifetimes.DeviceClient {
			t.Errorf("the device's certificate lasts %s, want %s", lifetime, testLifetimes.DeviceClient)
		}
		return certificate
	}
	first, second := issue(), issue()
	if first.SerialNumber.Cmp(second.SerialNumber) == 0 {
		t.Error("the second call returned the same certificate, not a renewed one")
	}

	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, err = machine.setup.IssueDeviceCertificate(t.Context(), &pb.IssueDeviceCertificateRequest{
		CertificateRequestDer: deviceRequest(t, other),
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("IssueDeviceCertificate() for a P-384 key = %v, want InvalidArgument", err)
	}
}
