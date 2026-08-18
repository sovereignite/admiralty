module github.com/sovereignite/trust

go 1.26.5

replace github.com/sovereignite/api => ../api

replace github.com/sovereignite/keymanager => ../keymanager

replace github.com/sovereignite/libp2p => ../libp2p

replace github.com/sovereignite/shared => ../shared

replace github.com/sovereignite/tpm => ../tpm

require (
	github.com/ipfs/go-cid v0.6.2
	github.com/libp2p/go-libp2p/core v0.43.0-rc2
	github.com/multiformats/go-multiaddr v0.16.1
	github.com/multiformats/go-multibase v0.3.0
	github.com/sovereignite/api v0.0.0-00010101000000-000000000000
	github.com/sovereignite/keymanager v0.0.0-00010101000000-000000000000
	github.com/sovereignite/libp2p v0.0.0-00010101000000-000000000000
	github.com/sovereignite/tpm v0.0.0
	google.golang.org/grpc v1.83.0
	google.golang.org/protobuf v1.36.12
)

require (
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.0 // indirect
	github.com/godbus/dbus/v5 v5.2.2 // indirect
	github.com/google/go-tpm v0.9.8 // indirect
	github.com/klauspost/cpuid/v2 v2.2.10 // indirect
	github.com/libp2p/go-buffer-pool v0.1.0 // indirect
	github.com/minio/sha256-simd v1.0.1 // indirect
	github.com/mr-tron/base58 v1.3.0 // indirect
	github.com/multiformats/go-base32 v0.1.0 // indirect
	github.com/multiformats/go-base36 v0.2.0 // indirect
	github.com/multiformats/go-multicodec v0.9.1 // indirect
	github.com/multiformats/go-multihash v0.2.3 // indirect
	github.com/multiformats/go-varint v0.1.0 // indirect
	github.com/spaolacci/murmur3 v1.1.0 // indirect
	golang.org/x/crypto v0.53.0 // indirect
	golang.org/x/exp v0.0.0-20250606033433-dcc06ee1d476 // indirect
	golang.org/x/net v0.55.0 // indirect
	golang.org/x/sys v0.46.0 // indirect
	golang.org/x/text v0.38.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260526163538-3dc84a4a5aaa // indirect
	lukechampine.com/blake3 v1.4.1 // indirect
)
