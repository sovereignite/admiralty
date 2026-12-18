module github.com/sovereignite/admiralty

go 1.26.5

replace github.com/sovereignite/signal => ../signal

replace github.com/sovereignite/armory => ../armory

replace github.com/sovereignite/hull => ../hull

replace github.com/sovereignite/galley => ../galley

replace github.com/sovereignite/anchor => ../anchor

require (
	github.com/ipfs/go-cid v0.6.2
	github.com/libp2p/go-libp2p v0.53.0
	github.com/multiformats/go-multiaddr v0.16.1
	github.com/multiformats/go-multibase v0.3.0
	github.com/sovereignite/armory v0.0.0-20260818184633-f75a8f9a7b3c
	github.com/sovereignite/galley v0.0.0-00010101000000-000000000000
	github.com/sovereignite/hull v0.0.0-20260818184646-3add026715cd
	github.com/sovereignite/signal v0.0.0
	google.golang.org/grpc v1.86.0
	google.golang.org/protobuf v1.36.12
)

require (
	github.com/coreos/go-systemd/v22 v22.8.0 // indirect
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.1 // indirect
	github.com/godbus/dbus/v5 v5.2.4 // indirect
	github.com/google/go-tpm v0.9.8 // indirect
	github.com/klauspost/cpuid/v2 v2.4.2 // indirect
	github.com/libp2p/go-buffer-pool v0.1.0 // indirect
	github.com/mr-tron/base58 v1.3.1 // indirect
	github.com/multiformats/go-base32 v0.1.0 // indirect
	github.com/multiformats/go-base36 v0.2.0 // indirect
	github.com/multiformats/go-multicodec v0.10.0 // indirect
	github.com/multiformats/go-multihash v0.3.0 // indirect
	github.com/multiformats/go-varint v0.1.0 // indirect
	github.com/sovereignite/anchor v0.0.0 // indirect
	github.com/spaolacci/murmur3 v1.1.0 // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/exp v0.0.0-20261217223541-e6460879a3b2 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20261214173527-5f09e1c32006 // indirect
	lukechampine.com/blake3 v1.5.3 // indirect
)
