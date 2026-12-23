# go-tls-psk

`tlspsk` implements TLS 1.2 plain pre-shared keys for provisioned devices, including SCP81 and SGP.02 peers. It wraps a stream as a `net.Conn`, supports both roles, and uses only the Go standard library. The module requires Go 1.26 or later and builds with `CGO_ENABLED=0`.

Use this package where a peer requires TLS 1.2 PSK. For new protocols, use TLS 1.3. Plain PSK has **no forward secrecy**. Anyone who obtains a PSK can decrypt previously recorded sessions made with it. Identities and hints are visible on the wire.

## Connect a device

Provision a separate random PSK per device. The API takes **raw bytes**, 16 to 64 per key. A hexadecimal provisioning value must be decoded first. A password is unsuitable. Identities must be valid UTF-8. Choose opaque identifiers to limit tracking.

The following configuration requires extended main secret (EMS) and encrypt-then-MAC (EtM) for CBC. It pins server keys to 32 bytes. Adapt that length to the provisioned keys.

```go
package devices

import (
	"context"
	"sync/atomic"

	"github.com/gomaja-labs/go-tls-psk"
)

type Directory map[string]tlspsk.PSKResult

func ServerConfig(current *atomic.Pointer[Directory]) *tlspsk.Config {
	return &tlspsk.Config{
		PSKLength:                   32,
		RequireExtendedMasterSecret: true,
		RequireEncryptThenMAC:       true,
		LookupPSK: func(_ context.Context, id []byte) (tlspsk.PSKResult, error) {
			directory := current.Load()
			if directory == nil {
				return tlspsk.PSKResult{}, nil
			}
			return (*directory)[string(id)], nil
		},
	}
}

func Dial(ctx context.Context, addr string, id, key []byte) (*tlspsk.Conn, error) {
	return tlspsk.DialContext(ctx, "tcp", addr, &tlspsk.Config{
		Identity:                    id,
		PSK:                         key,
		RecordSizeLimit:             1024,
		RequireExtendedMasterSecret: true,
		RequireEncryptThenMAC:       true,
	})
}
```

Pass the server config to `tlspsk.Listen` or wrap an accepted connection with `tlspsk.Server`. Wrap an existing client stream with `tlspsk.Client`. The first read or write runs the handshake. Call `HandshakeContext` explicitly to bound unauthenticated work and inspect `ConnectionState()` before processing application data. Both dial helpers complete the handshake before returning.

During the handshake, the earlier read or write deadline also cancels a pending `LookupPSK`. A canceled initiating handshake closes the transport. A canceled concurrent waiter leaves the initiating handshake running. Reads and writes may run concurrently. A read timeout preserves partial records. A failed write is terminal. `CloseWrite` sends `close_notify` and leaves reads available. Receiving `close_notify` stops application writes, triggers a bounded reply if needed, and releases connection resources. `Read` returns `io.EOF`. `Close` waits for any in-progress handshake, so `LookupPSK` must honor cancellation. A transport EOF without a peer close alert returns `io.ErrUnexpectedEOF`.

## Rotate a key without downtime

For a single device, publish the next key alongside the current one before reprovisioning the device. Swap the entire directory atomically. Preserve the entries for all other devices when building the replacement snapshot.

```go
func Rotate(current *atomic.Pointer[Directory], id string, next, previous []byte) {
	// This example has one device and a single provisioning writer.
	keys := [][]byte{next}
	if previous != nil {
		keys = append(keys, previous)
	}
	snapshot := Directory{id: {Keys: keys}}
	current.Store(&snapshot)
}
```

1. Call `Rotate` with both keys. The new key has index 0 and the previous key has index 1.
2. Update the device. Check the **server's** `ConnectionState().KeyIndex` after successful authentication. Both keys work in one handshake, without a retry or a second connection.
3. After cutover, publish just the new key by passing `nil` for `previous`. Existing connections retain their traffic keys. Close those connections separately if immediate revocation is required.

Keep configurations, published snapshots, and key slices immutable while in use. The caller owns those buffers. Erase retired keys only after all readers have released them. `LookupPSK` may run concurrently and should honor its context, avoid logging secrets and keep lookup latency consistent for hits and misses.

Return an empty result for an unknown identity. Errors, invalid key sets, and a wrong key fail closed with `decrypt_error`. The server tries two slots, substituting random keys for missing slots. It validates both the record and Finished before accepting a candidate. `SendUnknownPSKIdentityAlert` reveals unknown identities with alert 115 and is intended for protocol testing. To inspect an alert, use `errors.As` with a `tlspsk.AlertError`.

## Policy and wire limits

The default server preference follows this table. Set `CipherSuites` to restrict the list or change its order.

| Suite | ID | Protection |
| --- | --- | --- |
| `TLS_PSK_WITH_AES_128_GCM_SHA256` | `0x00A8` | AEAD |
| `TLS_PSK_WITH_AES_256_GCM_SHA384` | `0x00A9` | AEAD |
| `TLS_PSK_WITH_AES_128_CBC_SHA256` | `0x00AE` | CBC with HMAC-SHA-256 |
| `TLS_PSK_WITH_AES_256_CBC_SHA384` | `0x00AF` | CBC with HMAC-SHA-384 |
| `TLS_PSK_WITH_NULL_SHA256` | `0x00B0` | **Testing only. No confidentiality.** Requires `AllowNULL` |

- Clients offer EMS and offer EtM when CBC is enabled. Servers negotiate them when offered and applicable. The two `Require` flags default to false for legacy devices. Require both whenever the peer supports them. Prefer GCM. Legacy MAC-then-encrypt computes every candidate HMAC for the public record size and costs more CPU.
- `PSKResult.RequireEMS` and `RequireEtM` tighten policy after the identity arrives. A non-nil `AllowNULL` pointing to false vetoes NULL. No identity can enable a globally disabled suite.
- `MaxFragmentLength` requests 512, 1024, 2048, or 4096 bytes in both directions. `RecordSizeLimit` advertises a receive limit of 64 to 16384 bytes for protected records. The server honors RSL over MFL. The default is 16384. Clients that set only MFL omit RSL to preserve the MFL request. Check negotiation when a device depends on a small buffer.
- `ConnectionState.MaxFragmentLength` reports the symmetric limit. `RecordSizeLimit` reports the peer's effective receive limit. Zero means the corresponding extension was not negotiated. Limits apply to plaintext. Wire records also carry the header and suite-specific overhead.
- Each handshake message is capped at 16384 bytes including its header. Identities and hints can occupy at most 16378 bytes. The library sends empty session IDs, discards peer IDs and performs a full handshake every time. It supports no certificates, tickets, compression, renegotiation, DTLS or TLS 1.3.

[Standards, implementation boundaries and errata](docs/standards.md) describes the key schedule, record defenses, policy exceptions and application responsibilities.

## Verify

The tests use loopback sockets and synthetic keys. Install OpenSSL with TLS 1.2 PSK, `-no_ems`, `-no_etm` and the `kdf` command, plus `gnutls-cli` and `gnutls-serv` (Debian and Ubuntu package `gnutls-bin`). By default, an absent tool skips its own tests. The required mode fails if any peer is unavailable. The race detector needs a supported host with cgo enabled.

```sh
gofmt -l .
CGO_ENABLED=0 go build ./...
go test -count=1 ./...
TLSPSK_REQUIRE_INTEROP=1 go test -race -count=1 ./...
go vet ./...
GOOS=linux GOARCH=386 go vet ./...
staticcheck ./...
golangci-lint run ./...
go mod tidy -diff

go test -run='^$' -fuzz='^FuzzStatefulHandshake$' -fuzztime=10s -parallel=2 .
for target in FuzzServerHandshake FuzzClientHandshake FuzzRecordDecode FuzzParseClientHello FuzzParseServerHello; do
    go test -run='^$' -fuzz="^${target}$" -fuzztime=5s .
done
```

The differential suite exercises both roles against both implementations, checks actual TCP record sizes and exchanges 20 KiB of application data in each direction per positive matrix case. It also checks alert bytes, tampered records, key rotation, policy rejection, and PRF output.

[MIT license](LICENSE)
