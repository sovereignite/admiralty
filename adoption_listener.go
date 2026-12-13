// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package admiralty

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	pb "github.com/sovereignite/signal/v1"
)

// handshakeTimeout is how long a network connection may take until both sides
// have proven their keys.
const handshakeTimeout = 10 * time.Second

// adoptionServer is all of the Trust service that the network reaches. Every
// call but AdoptDevice is answered with Unimplemented.
type adoptionServer struct {
	pb.UnimplementedTrustServer

	trust *TrustServer
}

func (s adoptionServer) AdoptDevice(
	ctx context.Context,
	req *pb.AdoptDeviceRequest,
) (*pb.AdoptDeviceResponse, error) {
	return s.trust.AdoptDevice(ctx, req)
}

// serveAdoption opens the network listener on its first call. It returns the
// listener's port, which stays the same until Close.
func (s *TrustServer) serveAdoption(service *Service) (uint32, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.adoption != nil {
		return s.adoptionPort, nil
	}
	if s.listen == nil {
		return 0, errors.New("no network listener is configured for AdoptDevice")
	}
	listener, err := s.listen()
	if err != nil {
		return 0, fmt.Errorf("listen for AdoptDevice: %w", err)
	}
	address, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		_ = listener.Close()
		return 0, fmt.Errorf("listen for AdoptDevice: %s is not a TCP address", listener.Addr())
	}
	s.adoptionPort = uint32(address.Port)
	s.adoption = grpc.NewServer(
		grpc.Creds(credentials.NewTLS(&tls.Config{
			MinVersion: tls.VersionTLS13,
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				return service.adoptionTLS(hello.Context())
			},
		})),
		grpc.ConnectionTimeout(handshakeTimeout),
	)
	server := s.adoption
	pb.RegisterTrustServer(server, adoptionServer{trust: s})
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			slog.Error("the network listener for AdoptDevice ended", "error", err)
		}
	}()
	return s.adoptionPort, nil
}

// Close ends the network listener and its connections.
func (s *TrustServer) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.adoption != nil {
		s.adoption.Stop()
	}
}

// adoptionTLS is the TLS configuration of one new connection, with the
// certificates the last CreateDeviceCA call returned. A client needs a
// certificate under this machine's device root CA, the only CA admiralty knows;
// AdoptDevice then applies VerifyMutualTLSPeer to it.
func (s *Service) adoptionTLS(ctx context.Context) (*tls.Config, error) {
	certificates := s.created.Load()
	if certificates == nil {
		return nil, errors.New("the machine has no certificate")
	}
	root, err := x509.ParseCertificate(certificates.RootCA)
	if err != nil {
		return nil, fmt.Errorf("parse the device root CA: %w", err)
	}
	device, err := x509.ParseCertificate(certificates.Device)
	if err != nil {
		return nil, fmt.Errorf("parse the machine's certificate: %w", err)
	}
	clients := x509.NewCertPool()
	clients.AddCert(root)
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{certificates.Device, certificates.IssuingCA},
			PrivateKey: handshakeSigner{
				ctx:    ctx,
				keys:   s.config.KeyManager,
				public: device.PublicKey,
				turn:   s.handshakes,
			},
			Leaf: device,
		}},
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  clients,
		// A resumed session would skip both certificates.
		SessionTicketsDisabled: true,
	}, nil
}

// serverHandshakeText is what a TLS 1.3 server signs in front of the transcript
// hash (RFC 8446, section 4.4.3).
var serverHandshakeText = []byte(
	strings.Repeat(" ", 64) + "TLS 1.3, server CertificateVerify\x00",
)

// handshakeSigner signs one TLS connection with the machine's identity key,
// which armory holds. A connection needs the signature before its client is
// known, so only one at a time asks armory: the calls of the machine's own
// services then wait for one signature and not for all of them.
type handshakeSigner struct {
	ctx    context.Context
	keys   CertificateKeyManager
	public crypto.PublicKey
	turn   chan struct{}
}

var _ crypto.MessageSigner = handshakeSigner{}

func (s handshakeSigner) Public() crypto.PublicKey { return s.public }

// Sign implements crypto.Signer. crypto/tls calls SignMessage instead.
func (s handshakeSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("the identity key signs no digest, only a TLS handshake")
}

// SignMessage implements crypto.MessageSigner.
func (s handshakeSigner) SignMessage(
	_ io.Reader,
	message []byte,
	_ crypto.SignerOpts,
) ([]byte, error) {
	transcriptHash, ok := bytes.CutPrefix(message, serverHandshakeText)
	if !ok {
		return nil, errors.New("the identity key signs only the handshake of a TLS 1.3 server")
	}
	ctx, cancel := context.WithTimeout(s.ctx, handshakeTimeout)
	defer cancel()
	select {
	case s.turn <- struct{}{}:
		defer func() { <-s.turn }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	signature, err := s.keys.SignHandshake(ctx, transcriptHash)
	if err != nil {
		// The client only sees that the connection ended.
		slog.Error("a network connection was not signed", "error", err)
	}
	return signature, err
}
