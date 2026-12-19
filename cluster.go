// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package admiralty

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"time"

	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/sovereignite/signal/network"
	pb "github.com/sovereignite/signal/v1"
)

// ClusterCaller is the path of the SPIFFE ID of the only workload that admiralty
// answers on the cluster's socket: the IPFS node, which runs under the service account
// ipfs in the namespace ipfs.
const ClusterCaller = "/ns/ipfs/sa/ipfs"

// ClusterLimit is how long a connection to admiralty's cluster socket may take until
// both sides have proven their keys.
const ClusterLimit = 10 * time.Second

// ClusterServer answers the Trust calls of the cluster's workloads on admiralty's
// cluster socket: only GetOwner, for the cluster's IPFS node, which reads the owner's
// IPNS record. Every other call is unimplemented there.
type ClusterServer struct {
	pb.UnimplementedTrustServer
	trust *TrustServer
}

// NewClusterServer returns the Trust calls of the cluster's socket.
func (s *TrustServer) NewClusterServer() *ClusterServer {
	return &ClusterServer{trust: s}
}

// GetOwner returns who owns the machine, as on the Unix socket.
func (s *ClusterServer) GetOwner(ctx context.Context, request *emptypb.Empty) (*pb.GetOwnerResponse, error) {
	return s.trust.GetOwner(ctx, request)
}

// ClusterTLS returns the mutual TLS of the cluster's socket. admiralty shows the
// machine's certificate, and sign, armory's SignHandshake, signs the handshake with its
// key. A caller proves its key with its certificate of the cluster's mesh: one that the
// device root CA signed, through the mesh CA, for the SPIFFE ID
// spiffe://<the machine's trust domain>/ns/ipfs/sa/ipfs (ClusterCaller). Every other
// workload is refused, and every caller until the last CreateDeviceCA call gave the
// machine its certificates.
func (s *TrustServer) ClusterTLS(
	sign func(ctx context.Context, key, transcriptHash []byte) ([]byte, error),
) *tls.Config {
	certificate := network.MachineCertificate(
		func(context.Context) ([][]byte, error) { return s.machineCertificate() },
		sign,
	)
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return certificate(hello.Context())
		},
		ClientAuth: tls.RequireAnyClientCert,
		// VerifyConnection checks the caller against the machine's own root CA, which
		// crypto/tls does not know.
		VerifyConnection: func(state tls.ConnectionState) error {
			return s.checkClusterCaller(state.PeerCertificates)
		},
		SessionTicketsDisabled: true,
	}
}

// checkClusterCaller refuses every caller but the cluster's IPFS node. presented are
// the certificates that the caller sent, its own first.
func (s *TrustServer) checkClusterCaller(presented []*x509.Certificate) error {
	service, err := s.opened()
	if err != nil {
		return err
	}
	created := service.created.Load()
	if created == nil {
		return errors.New("the machine has no certificate yet")
	}
	if len(presented) == 0 {
		return errors.New("the caller sent no certificate")
	}
	root, err := x509.ParseCertificate(created.RootCA)
	if err != nil {
		return fmt.Errorf("the device root CA: %w", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	intermediates := x509.NewCertPool()
	for _, c := range presented[1:] {
		intermediates.AddCert(c)
	}
	leaf := presented[0]
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   service.config.Clock.Now(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return fmt.Errorf("the caller's certificate: %w", err)
	}
	if len(leaf.URIs) != 1 {
		return fmt.Errorf("the caller's certificate has %d URIs, not one SPIFFE ID", len(leaf.URIs))
	}
	// The whole ID, so that no query, fragment or escaped path passes.
	want := (&url.URL{
		Scheme: "spiffe",
		Host:   service.config.Identity.TrustDomain,
		Path:   ClusterCaller,
	}).String()
	if got := leaf.URIs[0].String(); got != want {
		return fmt.Errorf("admiralty answers only %s on the cluster's socket, not %s", want, got)
	}
	return nil
}
