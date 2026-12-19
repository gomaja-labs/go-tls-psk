// Package tlspsk implements the TLS 1.2 plain-PSK profile for provisioned
// devices. It has no certificates, session cache, tickets or renegotiation.
// PSK identities travel in cleartext. Plain PSK provides no forward secrecy.
package tlspsk

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"hash"
	"slices"
	"unicode/utf8"
)

// VersionTLS12 is the only supported protocol version.
const VersionTLS12 uint16 = 0x0303

// RFC 5487 §§2 and 3.1. The whitelist excludes finite-field DHE and RSA
// key exchanges under RFC 10015 §§3–4.
const (
	TLS_PSK_WITH_AES_128_GCM_SHA256 uint16 = 0x00a8
	TLS_PSK_WITH_AES_256_GCM_SHA384 uint16 = 0x00a9
	TLS_PSK_WITH_AES_128_CBC_SHA256 uint16 = 0x00ae
	TLS_PSK_WITH_AES_256_CBC_SHA384 uint16 = 0x00af
	TLS_PSK_WITH_NULL_SHA256        uint16 = 0x00b0
)

const (
	maxPlaintext = 1 << 14
	maxHandshake = 1 << 14 // Including the four-byte handshake header.
	minKey       = 16
	maxKey       = 64
)

// Config must remain immutable once passed to this package. The caller
// owns all input slices and must protect and eventually erase its PSKs.
type Config struct {
	// Identity and PSK are the client's UTF-8 identity and raw key bytes.
	// Use independent random keys with at least 128 bits of entropy.
	Identity []byte
	PSK      []byte

	// LookupPSK is required on servers and may run concurrently. Return an
	// empty result for an unknown identity. Errors also fail closed. Honor
	// context cancellation and avoid identity-dependent lookup latency.
	LookupPSK func(ctx context.Context, identity []byte) (PSKResult, error)
	// IdentityHint is sent only by servers. The default omits ServerKeyExchange.
	IdentityHint []byte

	// PSKLength pins the server's real and dummy key sizes (16 to 64 bytes).
	// Zero accepts mixed lengths and uses 16-byte dummies. Set this to the
	// provisioned size to equalize key processing across identities.
	PSKLength int

	// CipherSuites is the offer or server preference order. The default
	// prefers GCM to CBC and considers NULL last only if AllowNULL is set.
	CipherSuites []uint16
	// AllowNULL enables an integrity-only diagnostic suite. It exposes all
	// traffic and must remain false for production (RFC 9325 §4.1).
	AllowNULL bool
	// RequireEncryptThenMAC rejects legacy MAC-then-encrypt for CBC.
	RequireEncryptThenMAC bool
	// RequireExtendedMasterSecret rejects peers that omit EMS.
	RequireExtendedMasterSecret bool
	// SendUnknownPSKIdentityAlert explicitly reveals missing identities
	// with alert 115. Leave this off outside protocol tests.
	SendUnknownPSKIdentityAlert bool

	// MaxFragmentLength is a client request in bytes (512, 1024, 2048,
	// 4096 or zero to omit). Servers honor valid requests automatically.
	MaxFragmentLength int
	// RecordSizeLimit advertises a receive limit of 64 to 16384 bytes.
	// Zero defaults to 16384, except that clients requesting only
	// MaxFragmentLength omit this extension.
	// If both extensions are offered, record_size_limit takes precedence.
	RecordSizeLimit int
}

// PSKResult authorizes one identity. Policies can only tighten Config.
type PSKResult struct {
	// Keys contains zero, one or two raw PSKs in preference order.
	// The callback retains ownership and must keep them immutable.
	Keys       [][]byte
	RequireEMS bool
	RequireEtM bool
	// A non-nil false value disallows NULL even on a diagnostic server.
	AllowNULL *bool
}

// ConnectionState is a snapshot. All fields are zero before success.
type ConnectionState struct {
	Version     uint16
	CipherSuite uint16
	Identity    []byte
	// KeyIndex is the selected server candidate, or zero on a client.
	KeyIndex int
	// MaxFragmentLength is the negotiated symmetric limit in bytes.
	MaxFragmentLength int
	// RecordSizeLimit is the peer's effective receive limit in bytes.
	// Both limit fields are zero when the extension was not negotiated.
	RecordSizeLimit      int
	EncryptThenMAC       bool
	ExtendedMasterSecret bool
	HandshakeComplete    bool
}

type suite struct {
	id                    uint16
	hash                  func() hash.Hash
	keyLen, macLen, ivLen int
}

func (s suite) cbc() bool { return s.keyLen != 0 && s.macLen != 0 }
func (s suite) gcm() bool { return s.ivLen != 0 }

var supported = [...]suite{
	{TLS_PSK_WITH_AES_128_GCM_SHA256, sha256.New, 16, 0, 4},
	{TLS_PSK_WITH_AES_256_GCM_SHA384, sha512.New384, 32, 0, 4},
	{TLS_PSK_WITH_AES_128_CBC_SHA256, sha256.New, 16, sha256.Size, 0},
	{TLS_PSK_WITH_AES_256_CBC_SHA384, sha512.New384, 32, sha512.Size384, 0},
	{TLS_PSK_WITH_NULL_SHA256, sha256.New, 0, sha256.Size, 0},
}

func suiteByID(id uint16) suite {
	for _, s := range supported {
		if s.id == id {
			return s
		}
	}
	return suite{}
}

func (cfg *Config) suites() []uint16 {
	if cfg.CipherSuites != nil {
		return cfg.CipherSuites
	}
	ids := make([]uint16, 0, len(supported))
	for _, s := range supported {
		if s.keyLen != 0 || cfg.AllowNULL {
			ids = append(ids, s.id)
		}
	}
	return ids
}

func validPSK(n int) bool { return n >= minKey && n <= maxKey }

func (cfg *Config) validate(server bool) error {
	if cfg == nil {
		return errors.New("tlspsk: missing configuration")
	}
	if server {
		if cfg.LookupPSK == nil {
			return errors.New("tlspsk: missing LookupPSK")
		}
		if cfg.PSKLength != 0 && !validPSK(cfg.PSKLength) {
			return errors.New("tlspsk: invalid PSKLength")
		}
		if len(cfg.IdentityHint) > maxHandshake-6 {
			return errors.New("tlspsk: identity hint too long")
		}
	} else {
		if !validPSK(len(cfg.PSK)) {
			return errors.New("tlspsk: PSK must contain 16 to 64 bytes")
		}
		if len(cfg.Identity) > maxHandshake-6 || !utf8.Valid(cfg.Identity) {
			return errors.New("tlspsk: invalid identity")
		}
		if cfg.MaxFragmentLength != 0 && fragmentCode(cfg.MaxFragmentLength) == 0 {
			return errors.New("tlspsk: invalid max fragment length")
		}
	}
	if n := cfg.RecordSizeLimit; n != 0 && (n < 64 || n > maxPlaintext) {
		return errors.New("tlspsk: invalid record size limit")
	}
	ids := cfg.suites()
	if len(ids) == 0 {
		return errors.New("tlspsk: no cipher suites enabled")
	}
	for i, id := range ids {
		if suiteByID(id).id == 0 || (id == TLS_PSK_WITH_NULL_SHA256 && !cfg.AllowNULL) || slices.Contains(ids[:i], id) {
			return errors.New("tlspsk: unsupported, disabled or repeated cipher suite")
		}
	}
	return nil
}
