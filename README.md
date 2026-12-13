# trust

TPM-anchored trust store and PKI authority for Sovereignite nodes. Extracted
from [`github.com/sovereignite/sovereignite`](https://github.com/sovereignite/sovereignite)
(`internal/trust` + `cmd/trust`).

The root package `trust` maintains a persistent, cryptographically self-describing
store of node identities and their authorization state: it derives a stable peer
identity from a TPM 2.0 key, issues and verifies identity records and authorization
grants with domain-separated signatures, runs a CA over the node's trust domain,
enforces mTLS and role policies, and records relationships and uncertain-revocation
events to disk with strict directory-permission checks. `cmd/admiralty`
answers the `sovereignite.v1.Trust` calls on `/run/sovereignite/admiralty.sock`;
systemd listens on that socket and starts the program on the first call.
`CreateDeviceCA` gets the machine's IPNS name and peer ID in the request and
returns the device CA and the machine's own certificate. The program asks the
`armory` service for keys and certificates over its socket and never opens the
TPM.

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

- `kubernetes/sovereignite.io/trust/` — kustomize manifests (DaemonSet,
  namespace, service account).
- `.ko.yaml` — ko build entry (`main: ./cmd/trust`, static, `CGO_ENABLED=0`).
- `os/systemd/sovereignite-admiralty.{socket,service}` — systemd units.

## License

GPL-2.0-only. See [LICENSE](LICENSE).
