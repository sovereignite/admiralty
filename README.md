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

`SetupPolicy` authorizes `CreateDeviceCA` and nothing else, for a caller on that
socket; the socket unit admits root alone. Every call is authorized before it
gets an answer. The IPNS name and peer ID must be those of `armory`'s identity
key, because `armory` keeps the first root certificate with the name it has. An
error of `armory` has the code `Internal` and starts with `armory:` and the code
`armory` answered with. The other calls need a client certificate of an adopted
device, and `SetupPolicy` refuses them.

The lifetimes of the three certificates are separate values, `lifetimes` in
`cmd/admiralty/main.go`. None is set, so the call returns
`ErrCertificateLifetimeUnset` with the names of the missing ones, before it asks
`armory` for anything. The program does not start with a lifetime longer than that
of the certificate above it.

The program writes no files: its record lives as long as the process. `armory`
keeps the two CA certificates and returns them after every start; only the
machine's own certificate is new then, and after it has expired.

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
