# trust

TPM-anchored trust store and PKI authority for Sovereignite nodes. Extracted
from [`github.com/sovereignite/sovereignite`](https://github.com/sovereignite/sovereignite)
(`internal/trust` + `cmd/trust`).

The root package `trust` maintains a persistent, cryptographically self-describing
store of node identities and their authorization state: it derives a stable peer
identity from a TPM 2.0 key, issues and verifies identity records and authorization
grants with domain-separated signatures, runs a CA over the node's trust domain,
enforces mTLS and role policies, and records relationships and uncertain-revocation
events. `cmd/admiralty`
answers the `sovereignite.v1.Trust` calls on `/run/sovereignite/admiralty.sock`;
systemd listens on that socket and starts the program on the first call.
`CreateDeviceCA` gets the machine's IPNS name and peer ID in the request and
returns three certificates: the device root CA, the issuing CA the root signed,
and the machine's own, signed by the issuing CA. Whoever checks the machine's
certificate trusts the root and needs the issuing CA's certificate with it. The
program asks the `armory` service for keys and certificates over its socket and
never opens the TPM or HSM.

`SetupPolicy` authorizes `CreateDeviceCA`, `IssueMeshCA`, `IssueDeviceCertificate`
and `AdoptDevice` for a caller on that socket, which the socket unit gives to root
alone. Every other operation is refused. Every call is authorized before it gets an answer. The IPNS name and peer ID must be those of `armory`'s identity key,
because `armory` keeps the first root certificate with the name it has. An error of
`armory` has the code `Internal` and starts with `armory:` and the code `armory`
answered with. Only if the user has to prepare or unlock the key hardware first, the
code is `FailedPrecondition`, and the error has `armory`'s reason.

`AdoptDevice` makes the user's application the owner of a machine that has none.
The owner is the application's key: it gets the same answer again, also with a
renewed certificate, and everybody else is refused. The application calls
`sovereignite-setup`, which checks its key and the network it calls from, and passes
its name on. After a restart `AdoptDevice` does not wait for `CreateDeviceCA`.

`GetOwner` returns the SPIFFE ID of the machine's owner. It reads `admiralty`'s own
record and asks nobody, so it also answers before the machine has a name and while
`armory` is locked. `GetMachineCertificate` returns the machine's certificate and
that of the issuing CA for the other services.

The cluster's IPFS node calls `GetOwner` on `/run/sovereignite/cluster/admiralty.sock`
(`sovereignite-admiralty-cluster.socket`), for the owner's IPNS name: the trust domain
of the owner's SPIFFE ID. The kubernetes machine has `/run/sovereignite/cluster` bound
in. Only `GetOwner` answers there, over mutual TLS: `admiralty` shows the machine's
certificate with the issuing CA's, and `armory` signs the handshake. A caller proves
itself with its certificate of the cluster's mesh, one below the device root CA for
`spiffe://<the machine's trust domain>/ns/ipfs/sa/ipfs`, and every other caller is
refused. Until `CreateDeviceCA` gave the running program the machine's certificates,
every handshake there fails.

`IssueMeshCA` signs the CA of the cluster's mesh with the device root CA, for
`drydock`. The mesh CA's key is made in the cluster and stays there, and `admiralty`
gets a PKCS #10 request, from which only the key is used. The same key gets the same
certificate until that has passed two thirds of its life, also after a restart and
while `armory` is locked.

`IssueDeviceCertificate` signs a client certificate for the key of the owner's
device with the issuing CA, through `armory`'s profile `sovereignite-device-client-v1`.
`sovereignite-setup` calls it for `Setup.GetProfile`, which only the owner may call,
and a machine without an owner refuses it. The device makes its P-256 key and sends a
PKCS #10 request, from which only the key is used. The certificate's only name is the
SPIFFE ID of that key. It returns the certificate and that of the issuing CA. Every
call signs a new certificate for the same key, and the record keeps none of them.

The TCP port that `NetworkPort.OpenPort` opens is the old one for the user's
application. It answers no call any more.

The lifetimes of the certificates are separate values, `lifetimes` in
`cmd/admiralty/main.go`: 365 days for the device root CA, 90 days for the issuing CA
and for the mesh CA, 24 hours for the machine's own and for that of the owner's
device. The program does not start with a lifetime longer than a third of that of
the certificate above it.

The machine renews its own three by calling `CreateDeviceCA` again. A certificate that
has passed two thirds of its life is renewed with the same key, the root first.
Otherwise `armory` returns the CA certificates it keeps, the machine's own comes from
the program's record, and no key signs anything. Because the keys and names stay, a
certificate signed before a renewal is also valid under the renewed CA. A machine that
was off for longer than a CA certificate's life renews it with the next call.

`/var/lib/sovereignite/admiralty/trust.json` is the program's own record, with the
machine's owner, its certificate and that of the mesh CA. No other service reads it.
When the machine gets new keys and with them a new identity, the next `CreateDeviceCA`
starts a new record. The owner stays, the old certificates do not. `armory` keeps the
certificates of the root and the issuing CA and returns them after every start.

Sibling modules
[`github.com/sovereignite/armory`](https://github.com/sovereignite/armory),
[`github.com/sovereignite/hull`](https://github.com/sovereignite/hull),
[`github.com/sovereignite/anchor`](https://github.com/sovereignite/anchor), and
[`github.com/sovereignite/signal`](https://github.com/sovereignite/signal) are
resolved via local `replace` directives until they are published.

## Build & test

```sh
go build ./...
go test ./...
```

Note: the test suite's directory-permission checks assume a standard umask
(`0022`). With a group-writable umask (e.g. `0007`), Go 1.26's `t.TempDir()`
creates group-writable temp directories and the security checks reject them.

## Deploy

`os/systemd/sovereignite-admiralty.{socket,service}` and
`os/systemd/sovereignite-admiralty-cluster.socket` are the systemd units. The program
runs only under them.

`kubernetes/sovereignite.io/admiralty/` and `.ko.yaml` are from an earlier version
and do not work: the DaemonSet passes arguments that the program refuses, and
`.ko.yaml` names `./cmd/trust`, which does not exist.

## License

GPL-2.0-only. See [LICENSE](LICENSE).
