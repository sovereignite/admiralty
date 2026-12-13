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

`SetupPolicy` authorizes `CreateDeviceCA` and `IssueMeshCA` for a caller on that
socket, which the socket unit gives to root alone, and `AdoptDevice` for the user's
application. Every other operation is refused. Every call is authorized before it
gets an answer. The IPNS name and peer ID must be those of `armory`'s identity key,
because `armory` keeps the first root certificate with the name it has. An error of
`armory` has the code `Internal` and starts with `armory:` and the code `armory`
answered with. Only if the user has to prepare or unlock the key hardware first, the
code is `FailedPrecondition`, and the error has `armory`'s reason.

`AdoptDevice` makes the user's application the owner of a machine that has none.
The owner is the application's key: it gets the same answer again, also with a
renewed certificate, and everybody else is refused. While the machine has no owner,
only the network of its network card may call.

`GetOwner` returns the SPIFFE ID of the machine's owner. It reads `admiralty`'s own
record and asks nobody, so it also answers before the machine has a name and while
`armory` is locked. `GetMachineCertificate` returns the machine's certificate and
that of the issuing CA for the other services.

`IssueMeshCA` signs the CA of the cluster's mesh with the device root CA, for
`drydock`. The mesh CA's key is made in the cluster and stays there, and `admiralty`
gets a PKCS #10 request, from which only the key is used. The same key gets the same
certificate until that has passed two thirds of its life, also after a restart and
while `armory` is locked. A certificate of the mesh opens nothing on the network port,
because an application signs its certificate itself. `armory` does not have the
profile for this certificate yet and refuses it.

The user's application reaches `AdoptDevice`, and no other call, on a TCP port that
`NetworkPort.OpenPort` opens. The port is `signal/network`, the same as that of
`armory` and `drydock`: it checks the certificate of the application and whether it
may call. The machine shows its own certificate and that of the issuing CA, and a
new connection gets the newest ones. `armory` signs each connection with the
identity key, one at a time, because that key never leaves the TPM or HSM.

The lifetimes of the certificates are separate values, `lifetimes` in
`cmd/admiralty/main.go`: 365 days for the device root CA, 90 days for the issuing CA
and for the mesh CA, 24 hours for the machine's own. The program does not start with
a lifetime longer than a third of that of the certificate above it.

The machine renews its own three by calling `CreateDeviceCA` again. Every call
returns a new certificate for the machine. A CA certificate that has passed two
thirds of its life is renewed with the same key, the root first; otherwise `armory`
returns the one it keeps and the root key signs nothing. Because the keys and names
stay, a certificate signed before a renewal is also valid under the renewed CA. A
machine that was off for longer than a CA certificate's life renews it with the next
call.

`/var/lib/sovereignite/admiralty/trust.json` is the program's own record, with the
machine's owner and the mesh CA's certificate. No other service reads it. A record
without an owner is replaced when the machine gets a new identity; one with an owner
is not, and `CreateDeviceCA` returns an error. `armory` keeps the certificates of the
root and the issuing CA and returns them after every start.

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

`os/systemd/sovereignite-admiralty.{socket,service}` are the systemd units. The
program runs only under them.

`kubernetes/sovereignite.io/admiralty/` and `.ko.yaml` are from an earlier version
and do not work: the DaemonSet passes arguments that the program refuses, and
`.ko.yaml` names `./cmd/trust`, which does not exist.

## License

GPL-2.0-only. See [LICENSE](LICENSE).
