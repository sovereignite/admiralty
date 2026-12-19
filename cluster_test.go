// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package admiralty

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	pb "github.com/sovereignite/signal/v1"
)

// serveCluster answers on a cluster's socket of the machine, as cmd/admiralty does, and
// returns its path.
func serveCluster(t *testing.T, machine *networkMachine) string {
	t.Helper()
	listener := unixListener(t)
	server := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(machine.server.ClusterTLS(machine.keys.SignHandshake))),
		grpc.ConnectionTimeout(ClusterLimit),
	)
	pb.RegisterTrustServer(server, machine.server.NewClusterServer())
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	return listener.Addr().String()
}

// callCluster connects to the cluster's socket at path with the certificate, if there is
// one. shown gets the certificate that admiralty shows.
func callCluster(t *testing.T, path string, certificate *tls.Certificate, shown *[]byte) pb.TrustClient {
	t.Helper()
	config := &tls.Config{
		MinVersion: tls.VersionTLS13,
		// The IPFS node checks the machine's certificate; here it is compared after.
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if shown != nil && len(raw) != 0 {
				*shown = raw[0]
			}
			return nil
		},
	}
	if certificate != nil {
		config.Certificates = []tls.Certificate{*certificate}
	}
	connection, err := grpc.NewClient("unix://"+path, grpc.WithTransportCredentials(credentials.NewTLS(config)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	return pb.NewTrustClient(connection)
}

// clusterMachine is a machine with its certificates, an owner and a mesh CA.
type clusterMachine struct {
	*networkMachine
	owner   DeviceIdentity
	mesh    *x509.Certificate
	meshKey *ecdsa.PrivateKey
	device  []byte
}

func newClusterMachine(t *testing.T) clusterMachine {
	t.Helper()
	machine := newNetworkMachine(t)
	created := machine.createDeviceCA(t)
	owner, _ := testIdentity(t)
	if _, err := machine.adopt(t, owner); err != nil {
		t.Fatal(err)
	}
	meshKey := ecdsaKey(t, elliptic.P384())
	mesh, _ := machine.issueMesh(t, meshKey)
	return clusterMachine{
		networkMachine: machine,
		owner:          owner,
		mesh:           mesh,
		meshKey:        meshKey,
		device:         created.GetDeviceCertificateDer(),
	}
}

// workload returns the mesh's certificate for name, with the mesh CA's.
func (m clusterMachine) workload(t *testing.T, name string) *tls.Certificate {
	t.Helper()
	key := ecdsaKey(t, elliptic.P256())
	leaf := signedBy(t, m.mesh, m.meshKey, name, &key.PublicKey)
	return &tls.Certificate{Certificate: [][]byte{leaf.Raw, m.mesh.Raw}, PrivateKey: key}
}

func (m clusterMachine) ipfsNode() string {
	return "spiffe://" + m.identity.TrustDomain + ClusterCaller
}

func TestTheIPFSNodeGetsTheOwnerOnTheClusterSocket(t *testing.T) {
	machine := newClusterMachine(t)
	var shown []byte
	client := callCluster(t, serveCluster(t, machine.networkMachine), machine.workload(t, machine.ipfsNode()), &shown)
	answer, err := client.GetOwner(t.Context(), &emptypb.Empty{})
	if err != nil || answer.GetOwnerSpiffeId() != machine.owner.SPIFFEID {
		t.Fatalf("GetOwner() = %v, %v, want %s", answer, err, machine.owner.SPIFFEID)
	}
	if !bytes.Equal(shown, machine.device) {
		t.Error("the cluster's socket shows another certificate than the machine's")
	}
}

// The IPFS node may not set the machine up, adopt it or get certificates from it.
func TestTheClusterSocketAnswersOnlyGetOwner(t *testing.T) {
	machine := newClusterMachine(t)
	client := callCluster(t, serveCluster(t, machine.networkMachine), machine.workload(t, machine.ipfsNode()), nil)
	calls := map[string]func() error{
		"CreateDeviceCA": func() error {
			_, err := client.CreateDeviceCA(t.Context(), deviceCARequest(machine.identity))
			return err
		},
		"AdoptDevice": func() error {
			_, err := client.AdoptDevice(t.Context(), &pb.AdoptDeviceRequest{
				PeerId:              machine.identity.PeerID,
				ApplicationSpiffeId: machine.owner.SPIFFEID,
			})
			return err
		},
		"IssueMeshCA": func() error {
			_, err := client.IssueMeshCA(t.Context(), &pb.IssueMeshCARequest{
				CertificateRequestDer: meshRequest(t, ecdsaKey(t, elliptic.P384())),
			})
			return err
		},
		"GetMachineCertificate": func() error {
			_, err := client.GetMachineCertificate(t.Context(), &emptypb.Empty{})
			return err
		},
		"GetTrustRelationships": func() error {
			_, err := client.GetTrustRelationships(t.Context(), &emptypb.Empty{})
			return err
		},
	}
	for name, call := range calls {
		if err := call(); status.Code(err) != codes.Unimplemented {
			t.Errorf("%s() on the cluster's socket = %v, want Unimplemented", name, err)
		}
	}
}

// selfSignedCA is a CA that the device root CA did not sign.
func selfSignedCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key := ecdsaKey(t, elliptic.P256())
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "another mesh CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	encoded, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return parse(t, encoded), key
}

func TestTheClusterSocketRefusesEveryOtherCaller(t *testing.T) {
	machine := newClusterMachine(t)
	other, _ := testIdentity(t)
	foreign, foreignKey := selfSignedCA(t)
	foreignWorkload := ecdsaKey(t, elliptic.P256())
	foreignLeaf := signedBy(t, foreign, foreignKey, machine.ipfsNode(), &foreignWorkload.PublicKey)
	withoutMesh := machine.workload(t, machine.ipfsNode())
	withoutMesh.Certificate = withoutMesh.Certificate[:1]
	path := serveCluster(t, machine.networkMachine)
	for name, certificate := range map[string]*tls.Certificate{
		"without a certificate":            nil,
		"another workload":                 machine.workload(t, "spiffe://"+machine.identity.TrustDomain+"/ns/ipfs/sa/other"),
		"another namespace":                machine.workload(t, "spiffe://"+machine.identity.TrustDomain+"/ns/other/sa/ipfs"),
		"the IPFS node with a query":       machine.workload(t, machine.ipfsNode()+"?a=b"),
		"the IPFS node of another machine": machine.workload(t, "spiffe://"+other.TrustDomain+ClusterCaller),
		"the owner's device":               machine.workload(t, machine.owner.SPIFFEID),
		"another CA":                       {Certificate: [][]byte{foreignLeaf.Raw, foreign.Raw}, PrivateKey: foreignWorkload},
		"without the mesh CA":              withoutMesh,
	} {
		answer, err := callCluster(t, path, certificate, nil).GetOwner(t.Context(), &emptypb.Empty{})
		if err == nil {
			t.Errorf("GetOwner() on the cluster's socket %s = %v", name, answer)
		}
	}
}

// Until CreateDeviceCA gave the machine its certificates, admiralty has nothing to
// show and nothing to check a caller against.
func TestTheClusterSocketRefusesEveryoneBeforeCreateDeviceCA(t *testing.T) {
	machine := newNetworkMachine(t)
	ca, key := selfSignedCA(t)
	workload := ecdsaKey(t, elliptic.P256())
	leaf := signedBy(t, ca, key, "spiffe://"+machine.identity.TrustDomain+ClusterCaller, &workload.PublicKey)
	client := callCluster(t, serveCluster(t, machine), &tls.Certificate{
		Certificate: [][]byte{leaf.Raw, ca.Raw},
		PrivateKey:  workload,
	}, nil)
	if answer, err := client.GetOwner(t.Context(), &emptypb.Empty{}); err == nil {
		t.Errorf("GetOwner() on the cluster's socket before CreateDeviceCA = %v", answer)
	}
	if err := machine.server.checkClusterCaller([]*x509.Certificate{leaf, ca}); err == nil {
		t.Error("checkClusterCaller() before CreateDeviceCA accepts the caller")
	}
}
