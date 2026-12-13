// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package admiralty

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/sovereignite/signal/socket"
	pb "github.com/sovereignite/signal/v1"
)

var testSetupPolicy = SetupPolicy{
	CALifetime:          2 * time.Hour,
	CertificateLifetime: time.Hour,
}

func callerContext(address net.Addr) context.Context {
	return peer.NewContext(context.Background(), &peer.Peer{Addr: address})
}

func TestSetupPolicyAuthorizesOnlyTheSetupOperationsOnTheLocalSocket(t *testing.T) {
	t.Parallel()

	local := callerContext(&net.UnixAddr{Net: "unix"})
	remote := callerContext(&net.TCPAddr{IP: net.IPv6loopback, Port: 1})
	for _, operation := range []Operation{
		OperationAdopt,
		OperationRevokeRelationship,
		OperationInitializeCA,
		OperationIssueMTLSCertificate,
		OperationRevokeCertificate,
		OperationFederate,
		"unknown",
	} {
		intent := AuthorizationIntent{Operation: operation, CurrentRevision: 7}
		var want error
		if operation != OperationInitializeCA && operation != OperationIssueMTLSCertificate {
			want = ErrAuthorizationUnavailable
		}
		if _, err := testSetupPolicy.Authorize(local, intent); !errors.Is(err, want) {
			t.Errorf("%s on the local socket = %v, want %v", operation, err, want)
		}
		if want == nil {
			want = ErrNotAuthorized
		}
		for name, ctx := range map[string]context.Context{
			"over TCP":         remote,
			"without a caller": context.Background(),
		} {
			if _, err := testSetupPolicy.Authorize(ctx, intent); !errors.Is(err, want) {
				t.Errorf("%s %s = %v, want %v", operation, name, err, want)
			}
		}
	}
}

func TestSetupPolicyWithoutLifetimesReturnsTheirError(t *testing.T) {
	t.Parallel()

	ctx := callerContext(&net.UnixAddr{Net: "unix"})
	for _, test := range []struct {
		policy    SetupPolicy
		operation Operation
	}{
		{SetupPolicy{CertificateLifetime: time.Hour}, OperationInitializeCA},
		{SetupPolicy{CALifetime: time.Hour}, OperationIssueMTLSCertificate},
	} {
		_, err := test.policy.Authorize(ctx, AuthorizationIntent{Operation: test.operation})
		if !errors.Is(err, ErrCertificateLifetimeUnset) {
			t.Errorf("%s = %v, want ErrCertificateLifetimeUnset", test.operation, err)
		}
	}
}

// setupService is the service as cmd/admiralty configures it, without a public
// snapshot builder or a publisher, and with lifetimes.
func setupService(manager CertificateKeyManager) func(context.Context, DeviceIdentity) (*Service, error) {
	return func(ctx context.Context, identity DeviceIdentity) (*Service, error) {
		service, err := NewService(ServiceConfig{
			Identity:                   identity,
			Store:                      NewMemoryStore(),
			KeyManager:                 manager,
			Policy:                     testSetupPolicy,
			MaximumGrantLifetime:       10 * time.Minute,
			MaximumCertificateLifetime: 24 * time.Hour,
		})
		if err != nil {
			return nil, err
		}
		return service, service.Open(ctx)
	}
}

// startTrust serves one fresh trust service, as after a start of the machine.
func startTrust(t *testing.T, manager CertificateKeyManager, listener net.Listener) pb.TrustClient {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() {
		served <- socket.ServeListener(ctx, listener, func(server *grpc.Server) {
			pb.RegisterTrustServer(server, NewTrustServerForSetup(setupService(manager)))
		})
	}()
	target := "passthrough:///" + listener.Addr().String()
	if listener.Addr().Network() == "unix" {
		target = "unix://" + listener.Addr().String()
	}
	connection, err := grpc.NewClient(target, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = connection.Close()
		cancel()
		if err := <-served; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	return pb.NewTrustClient(connection)
}

func unixListener(t *testing.T) net.Listener {
	t.Helper()
	// A socket path is limited to about 100 bytes, t.TempDir() can be longer.
	directory, err := os.MkdirTemp("", "a")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	listener, err := net.Listen("unix", filepath.Join(directory, "a.sock"))
	if err != nil {
		t.Fatal(err)
	}
	return listener
}

func TestCreateDeviceCAOverTheLocalSocketAfterEveryStart(t *testing.T) {
	local, localPrivate := testIdentity(t)
	manager := newSoftwareKeyManager(t, localPrivate)
	request := &pb.CreateDeviceCARequest{IpnsName: local.CanonicalIPNS, PeerId: local.PeerID}

	var firstCA *x509.Certificate
	serials := make(map[string]struct{})
	for range 2 {
		response, err := startTrust(t, manager, unixListener(t)).CreateDeviceCA(t.Context(), request)
		if err != nil {
			t.Fatal(err)
		}
		ca, err := x509.ParseCertificate(response.GetCaCertificateDer())
		if err != nil {
			t.Fatal(err)
		}
		device, err := x509.ParseCertificate(response.GetDeviceCertificateDer())
		if err != nil {
			t.Fatal(err)
		}
		if got := ca.NotAfter.Sub(ca.NotBefore); got != testSetupPolicy.CALifetime {
			t.Errorf("CA lifetime = %s", got)
		}
		if got := device.NotAfter.Sub(device.NotBefore); got != testSetupPolicy.CertificateLifetime {
			t.Errorf("device certificate lifetime = %s", got)
		}
		serials[ca.SerialNumber.String()] = struct{}{}
		serials[device.SerialNumber.String()] = struct{}{}
		if firstCA == nil {
			firstCA = ca
		}
		// Whoever trusts the CA certificate of the first start accepts the
		// machine after the second: the key is the same.
		roots := x509.NewCertPool()
		roots.AddCert(firstCA)
		if _, err := device.Verify(x509.VerifyOptions{Roots: roots}); err != nil {
			t.Errorf("verify against the first CA certificate: %v", err)
		}
	}
	if len(serials) != 4 {
		t.Errorf("four certificates of one CA have %d serials", len(serials))
	}
}

func TestCreateDeviceCAOverTCPIsDenied(t *testing.T) {
	local, localPrivate := testIdentity(t)
	manager := newSoftwareKeyManager(t, localPrivate)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, err = startTrust(t, manager, listener).CreateDeviceCA(
		t.Context(),
		&pb.CreateDeviceCARequest{IpnsName: local.CanonicalIPNS, PeerId: local.PeerID},
	)
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("CreateDeviceCA() over TCP = %v, want PermissionDenied", err)
	}
	if len(manager.requests) != 0 {
		t.Fatalf("%d certificates were issued", len(manager.requests))
	}
}

type movingClock struct{ now time.Time }

func (c *movingClock) Now() time.Time { return c.now }

func TestCreateDeviceCAReplacesExpiredCertificates(t *testing.T) {
	t.Parallel()

	local, localPrivate := testIdentity(t)
	clock := &movingClock{now: testNow}
	service, err := NewService(ServiceConfig{
		Identity:   local,
		Store:      NewMemoryStore(),
		KeyManager: newSoftwareKeyManager(t, localPrivate),
		Policy: AuthorizationPolicyFunc(func(
			_ context.Context,
			intent AuthorizationIntent,
		) (AuthorizationGrant, error) {
			return AuthorizationGrant{
				GrantID:              "expiry_" + string(intent.Operation) + clock.now.Format("_150405"),
				ExpectedRevision:     intent.CurrentRevision,
				ExpiresAt:            clock.now.Add(time.Minute),
				CertificateNotBefore: clock.now,
				CertificateNotAfter:  clock.now.Add(time.Hour),
			}, nil
		}),
		Clock:                      clock,
		MaximumGrantLifetime:       10 * time.Minute,
		MaximumCertificateLifetime: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Open(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := service.CreateDeviceCA(t.Context()); err != nil {
		t.Fatal(err)
	}
	clock.now = clock.now.Add(2 * time.Hour)
	ca, device, err := service.CreateDeviceCA(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !certificateCurrent(ca, clock.now) || !certificateCurrent(device, clock.now) {
		t.Fatal("CreateDeviceCA returned an expired certificate")
	}
}
