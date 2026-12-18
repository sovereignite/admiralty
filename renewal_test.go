// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package admiralty

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"maps"
	"testing"
	"time"

	"github.com/sovereignite/armory"
)

const day = 24 * time.Hour

// yearly are the lifetimes cmd/admiralty uses.
var yearly = CertificateLifetimes{RootCA: 365 * day, IssuingCA: 90 * day, MeshCA: 90 * day, Device: day, DeviceClient: day}

// renewingMachine is a machine whose setup calls CreateDeviceCA.
type renewingMachine struct {
	identity DeviceIdentity
	keys     *softwareKeyManager
	clock    *movingClock
	service  *Service
}

func newRenewingMachine(t *testing.T) *renewingMachine {
	t.Helper()
	identity, private := testIdentity(t)
	clock := &movingClock{now: testNow}
	keys := newSoftwareKeyManager(t, private)
	keys.clock = clock
	machine := &renewingMachine{identity: identity, keys: keys, clock: clock}
	machine.start(t)
	return machine
}

// start forgets what the service holds, as a restart does.
func (m *renewingMachine) start(t *testing.T) {
	t.Helper()
	m.service = openAt(t, m.identity, m.keys, m.clock, 1+uint64(m.clock.now.Unix()), yearly)
}

// certificates is a parsed answer of CreateDeviceCA.
type certificates struct{ root, issuing, device *x509.Certificate }

// create calls CreateDeviceCA and checks the answer as a peer of the machine
// does, which trusts the root alone.
func (m *renewingMachine) create(t *testing.T) certificates {
	t.Helper()
	answer, err := m.service.CreateDeviceCA(t.Context())
	if err != nil {
		t.Fatalf("CreateDeviceCA() after %s = %v", m.clock.now.Sub(testNow), err)
	}
	var parsed certificates
	for _, certificate := range []struct {
		target **x509.Certificate
		der    []byte
	}{
		{&parsed.root, answer.RootCA},
		{&parsed.issuing, answer.IssuingCA},
		{&parsed.device, answer.Device},
	} {
		*certificate.target, err = x509.ParseCertificate(certificate.der)
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := parsed.verify(parsed.root, m.clock.now); err != nil {
		t.Fatalf("the answer after %s: %v", m.clock.now.Sub(testNow), err)
	}
	if parsed.device.NotAfter.After(parsed.issuing.NotAfter) ||
		parsed.issuing.NotAfter.After(parsed.root.NotAfter) {
		t.Fatalf("after %s a certificate outlives its issuer", m.clock.now.Sub(testNow))
	}
	return parsed
}

func (c certificates) verify(root *x509.Certificate, now time.Time) error {
	roots, issuers := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	issuers.AddCert(c.issuing)
	_, err := c.device.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: issuers,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	return err
}

func TestAYearOfDailyCalls(t *testing.T) {
	for name, restart := range map[string]bool{
		"one process":       false,
		"a start every day": true,
	} {
		t.Run(name, func(t *testing.T) {
			machine := newRenewingMachine(t)
			before := machine.create(t)
			renewedRoot, renewedIssuing := []int{}, []int{}
			for today := 1; today <= 365; today++ {
				machine.clock.now = testNow.Add(time.Duration(today) * day)
				if restart {
					machine.start(t)
				}
				now := machine.create(t)
				if now.device.Equal(before.device) {
					t.Fatalf("day %d has the machine certificate of the day before", today)
				}
				if !samePublicKey(now.root.PublicKey, before.root.PublicKey) ||
					!samePublicKey(now.issuing.PublicKey, before.issuing.PublicKey) {
					t.Fatalf("day %d has another CA key", today)
				}
				if !now.root.Equal(before.root) {
					renewedRoot = append(renewedRoot, today)
				}
				if !now.issuing.Equal(before.issuing) {
					renewedIssuing = append(renewedIssuing, today)
				}
				// A peer can still hold the old root, or the old issuing CA.
				if err := now.verify(before.root, machine.clock.now); err != nil {
					t.Fatalf("day %d with the root of the day before: %v", today, err)
				}
				mixed := certificates{issuing: before.issuing, device: now.device}
				if err := mixed.verify(now.root, machine.clock.now); err != nil {
					t.Fatalf("day %d with the issuing CA of the day before: %v", today, err)
				}
				before = now
			}
			// Two thirds of 365 days are 243 days and 8 hours.
			if len(renewedRoot) != 1 || renewedRoot[0] != 244 {
				t.Errorf("the root was renewed on the days %v", renewedRoot)
			}
			if len(renewedIssuing) != 6 || renewedIssuing[0] != 60 || renewedIssuing[5] != 360 {
				t.Errorf("the issuing CA was renewed on the days %v", renewedIssuing)
			}
			if want := map[armory.Role]int{
				armory.RoleDeviceRootCA:    2 + 7,
				armory.RoleDeviceIssuingCA: 366,
			}; !maps.Equal(machine.keys.signed, want) {
				t.Errorf("signatures = %v, want %v", machine.keys.signed, want)
			}
			snapshot, err := machine.service.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			if len(snapshot.Certificates) > 2 || len(snapshot.AppliedGrants) > 3 ||
				len(snapshot.BurnedSerials) != 0 || len(snapshot.PendingCertificates) != 0 {
				t.Errorf(
					"the record grew: %d certificates, %d grants, %d burned, %d pending",
					len(snapshot.Certificates),
					len(snapshot.AppliedGrants),
					len(snapshot.BurnedSerials),
					len(snapshot.PendingCertificates),
				)
			}
		})
	}
}

func TestAMachineThatWasOffRenewsWhatHasEnded(t *testing.T) {
	for name, test := range map[string]struct {
		off       time.Duration
		restart   bool
		rootKey   int
		sameRoot  bool
		sameChild bool
	}{
		"a month":                          {off: 30 * day, restart: true, rootKey: 2, sameRoot: true, sameChild: true},
		"longer than the issuing CA":       {off: 100 * day, restart: true, rootKey: 3, sameRoot: true},
		"longer than the root":             {off: 400 * day, restart: true, rootKey: 4},
		"suspended longer than the issuer": {off: 100 * day, rootKey: 3, sameRoot: true},
		"suspended longer than the root":   {off: 400 * day, rootKey: 4},
	} {
		t.Run(name, func(t *testing.T) {
			machine := newRenewingMachine(t)
			before := machine.create(t)
			machine.clock.now = machine.clock.now.Add(test.off)
			if test.restart {
				machine.start(t)
			}
			after := machine.create(t)
			if before.root.Equal(after.root) != test.sameRoot ||
				before.issuing.Equal(after.issuing) != test.sameChild {
				t.Error("the wrong CA certificates were renewed")
			}
			if !samePublicKey(before.root.PublicKey, after.root.PublicKey) ||
				!samePublicKey(before.issuing.PublicKey, after.issuing.PublicKey) {
				t.Error("a CA has another key")
			}
			if signed := machine.keys.signed[armory.RoleDeviceRootCA]; signed != test.rootKey {
				t.Errorf("the root key signed %d times, want %d", signed, test.rootKey)
			}
		})
	}
}

// renewalAnswer changes what armory answers to a renewal.
type renewalAnswer struct {
	*softwareKeyManager

	change func(encoded []byte, err error) ([]byte, error)
}

func (m *renewalAnswer) IssueCertificate(
	ctx context.Context,
	request armory.CertificateRequest,
) ([]byte, error) {
	encoded, err := m.softwareKeyManager.IssueCertificate(ctx, request)
	if m.change != nil && (request.Profile == armory.ProfileDeviceCARenewal ||
		request.Profile == armory.ProfileSubordinateCARenewal) {
		return m.change(encoded, err)
	}
	return encoded, err
}

// armory can keep the new certificate although its answer does not arrive. The
// next call must use that one and not have another signed.
func TestARenewalWhoseAnswerIsLost(t *testing.T) {
	machine := newRenewingMachine(t)
	before := machine.create(t)
	lost := errors.New("the connection ended")
	answer := &renewalAnswer{
		softwareKeyManager: machine.keys,
		change:             func([]byte, error) ([]byte, error) { return nil, lost },
	}
	machine.service.config.KeyManager = namedKeyManager{answer}
	machine.clock.now = testNow.Add(70 * day)
	if _, err := machine.service.CreateDeviceCA(t.Context()); !errors.Is(err, lost) {
		t.Fatalf("CreateDeviceCA() = %v, want armory's error", err)
	}
	answer.change = nil
	after := machine.create(t)
	if before.issuing.Equal(after.issuing) {
		t.Error("the issuing CA was not renewed")
	}
	if signed := machine.keys.signed[armory.RoleDeviceRootCA]; signed != 3 {
		t.Errorf("the root key signed %d times, want 3", signed)
	}
}

func TestARenewalMustReturnTheRequestedCertificate(t *testing.T) {
	machine := newRenewingMachine(t)
	before := machine.create(t)
	machine.service.config.KeyManager = namedKeyManager{&renewalAnswer{
		softwareKeyManager: machine.keys,
		change: func([]byte, error) ([]byte, error) {
			return before.issuing.Raw, nil
		},
	}}
	machine.clock.now = testNow.Add(70 * day)
	if _, err := machine.service.CreateDeviceCA(t.Context()); err == nil {
		t.Fatal("CreateDeviceCA() accepted the old certificate as a renewed one")
	}
	snapshot, err := machine.service.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(snapshot.IssuingCACertificate, before.issuing.Raw) {
		t.Error("the issuing CA changed")
	}
}

// With a child's lifetime above a third of its issuer's, the issuer could end
// first while it is too early to renew it.
func TestLifetimesLeaveTimeToRenewTheIssuer(t *testing.T) {
	for name, test := range map[string]struct {
		lifetimes CertificateLifetimes
		valid     bool
	}{
		"the decided ones":    {yearly, true},
		"exactly a third":     {CertificateLifetimes{RootCA: 9 * day, IssuingCA: 3 * day, Device: day}, true},
		"issuing CA too long": {CertificateLifetimes{RootCA: 9 * day, IssuingCA: 3*day + 1, Device: day}, false},
		"mesh CA a third":     {CertificateLifetimes{RootCA: 9 * day, MeshCA: 3 * day}, true},
		"mesh CA too long":    {CertificateLifetimes{RootCA: 9 * day, MeshCA: 3*day + 1}, false},
		"device too long":     {CertificateLifetimes{RootCA: 9 * day, IssuingCA: 3 * day, Device: day + 1}, false},
		"none is set":         {CertificateLifetimes{}, true},
	} {
		if err := test.lifetimes.Validate(); (err == nil) != test.valid {
			t.Errorf("Validate() of %s = %v", name, err)
		}
	}
}

// A revocation refers to the record of its certificate, also after that has
// ended.
func TestARevokedMachineCertificateStaysInTheRecord(t *testing.T) {
	machine := newRenewingMachine(t)
	machine.create(t)
	current, err := machine.service.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	var revoked string
	for id, record := range current.Certificates {
		revoked = id
		record.Status = CertificateStatusRevoked
		record.RevokedAt = machine.clock.now
		current.Certificates[id] = record
		current.Revocations[id] = RevocationRecord{
			CertificateID:  id,
			Serial:         record.Serial,
			Kind:           RevocationKindMTLS,
			CertificateDER: record.DER,
			RevokedAt:      record.RevokedAt,
		}
	}
	current.Revision++
	if err := machine.service.commitCandidate(current.Revision-1, current); err != nil {
		t.Fatal(err)
	}
	machine.clock.now = machine.clock.now.Add(2 * day)
	machine.create(t)
	after, err := machine.service.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := after.Certificates[revoked]; !exists {
		t.Error("the record of the revoked certificate is gone")
	}
}
