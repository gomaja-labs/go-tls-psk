package tlspsk

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"testing"
)

func bareClient() []byte {
	h := clientHello{suites: []uint16{0xa8}}
	return h.marshal()
}

func bareServer() []byte {
	h := serverHello{suite: 0xa8}
	return h.marshal()
}

func extension(id uint16, b ...byte) []byte { return appendExtension(nil, id, b) }

func TestHelloEncoding(t *testing.T) {
	// Empty session ID, one suite, a singleton null compression vector.
	if !bytes.Equal(bareClient()[34:], []byte{0, 0, 2, 0, 0xa8, 1, 0}) || !bytes.Equal(bareServer()[34:], []byte{0, 0, 0xa8, 0}) {
		t.Fatal("unexpected session or compression")
	}
	for _, server := range []bool{false, true} {
		b := bareClient()
		parse := func(p []byte) error { _, e := parseClientHello(p); return e }
		if server {
			b = bareServer()
			parse = func(p []byte) error { _, e := parseServerHello(p); return e }
		}
		if err := parse(b); err != nil {
			t.Fatal(err)
		}
		for n := range len(b) {
			if err := parse(b[:n]); err == nil {
				t.Fatalf("truncated hello server=%t length=%d", server, n)
			}
		}
		for _, tail := range [][]byte{{1}, {0, 1}, {0, 2, 0, 0}, {0, 0, 1}, {0, 4, 0, 1, 0, 1}} {
			if err := parse(append(bytes.Clone(b), tail...)); !errors.Is(err, decodeError) {
				t.Fatalf("trailing or truncated extension %x: %v", tail, err)
			}
		}
		bad := bytes.Clone(b)
		bad[len(bad)-1] = 1
		if err := parse(bad); !errors.Is(err, illegalParameter) {
			t.Fatalf("compression: %v", err)
		}
		bad = bytes.Clone(b)
		bad[1] = 2
		if err := parse(bad); !errors.Is(err, protocolVersion) {
			t.Fatalf("TLS 1.1: %v", err)
		}
		bad = append(bytes.Clone(b[:34]), 33)
		bad = append(bad, make([]byte, 33)...)
		bad = append(bad, b[35:]...)
		if err := parse(bad); !errors.Is(err, decodeError) {
			t.Fatalf("session length: %v", err)
		}
	}
	for _, tail := range [][]byte{{0, 0, 1, 0}, {0, 1, 0, 1, 0}, {0, 2, 0, 0xa8, 0}, {0, 2, 0, 0xa8, 2, 1, 2}} {
		if _, err := parseClientHello(append(bareClient()[:35], tail...)); err == nil {
			t.Fatalf("accepted vector %x", tail)
		}
	}
}

func TestExtensionErrors(t *testing.T) {
	for _, tc := range []struct {
		name           string
		ext            []byte
		client, server error
	}{
		{"MFL-empty", extension(1), illegalParameter, illegalParameter},
		{"MFL-zero", extension(1, 0), illegalParameter, illegalParameter},
		{"MFL-large", extension(1, 5), illegalParameter, illegalParameter},
		{"MFL-trailing", extension(1, 1, 0), illegalParameter, illegalParameter},
		{"RSL-short", extension(28, 64), decodeError, decodeError},
		{"RSL-low", extension(28, 0, 63), illegalParameter, illegalParameter},
		{"RSL-trailing", extension(28, 0, 64, 0), decodeError, decodeError},
		{"RSL-future", extension(28, 0xff, 0xff), nil, illegalParameter},
		{"EtM-trailing", extension(22, 0), decodeError, decodeError},
		{"EMS-trailing", extension(23, 0), decodeError, decodeError},
		{"RI-empty", extension(0xff01), handshakeFailure, handshakeFailure},
		{"RI-rehandshake", extension(0xff01, 1, 1), handshakeFailure, handshakeFailure},
		{"duplicate", append(extension(23), extension(23)...), illegalParameter, illegalParameter},
		{"unknown", extension(0xaabb, 0xff), nil, unsupportedExtension},
		{"padding", extension(21, 0, 0), nil, unsupportedExtension},
		{"bad-padding", extension(21, 1), illegalParameter, unsupportedExtension},
		{"no-TLS12", extension(43, 2, 3, 4), protocolVersion, unsupportedExtension},
		{"empty-versions", extension(43, 0), decodeError, unsupportedExtension},
		{"odd-versions", extension(43, 1, 3), decodeError, unsupportedExtension},
		{"versions-trailing", extension(43, 2, 3, 3, 1), decodeError, unsupportedExtension},
		{"versions", extension(43, 4, 3, 4, 3, 3), nil, unsupportedExtension},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseClientHello(appendVector(bareClient(), tc.ext))
			if !errors.Is(err, tc.client) {
				t.Errorf("client hello: %v, want %v", err, tc.client)
			}
			_, err = parseServerHello(appendVector(bareServer(), tc.ext))
			if !errors.Is(err, tc.server) {
				t.Errorf("server hello: %v, want %v", err, tc.server)
			}
		})
	}
	dup := append(extension(0xaabb), extension(0xaabb)...)
	if _, err := parseClientHello(appendVector(bareClient(), dup)); !errors.Is(err, illegalParameter) {
		t.Fatalf("unknown duplicate: %v", err)
	}
}

func TestSizeNegotiation(t *testing.T) {
	cfg := serverConfig(testKey)
	for code := 1; code <= 4; code++ {
		m := extension(1, byte(code))
		ch, err := parseClientHello(appendVector(bareClient(), m))
		if err != nil {
			t.Fatal(err)
		}
		sh, err := cfg.negotiate(ch)
		if err != nil || sh.ext.mfl != 256<<code || !bytes.Equal(sh.marshal(), appendVector(bareServer(), m)) {
			t.Fatalf("MFL %d not echoed: %v", code, err)
		}
	}
	for _, n := range []int{64, 65, 1234, 16384, 16385, 65535} {
		rsl := extension(28, byte(n>>8), byte(n))
		mfl := extension(1, 1)
		for _, ext := range [][]byte{append(mfl, rsl...), append(rsl, mfl...), append(extension(1, 0), rsl...)} {
			ch, err := parseClientHello(appendVector(bareClient(), ext))
			if err != nil || ch.ext.mfl != 0 || ch.ext.rsl != min(n, 16384) {
				t.Fatalf("RSL %d precedence %+v, %v", n, ch.ext, err)
			}
			sh, err := cfg.negotiate(ch)
			if err != nil || sh.ext.rsl != 16384 || sh.ext.mfl != 0 {
				t.Fatalf("RSL echo %+v, %v", sh.ext, err)
			}
			if _, err = parseServerHello(appendVector(bareServer(), ext)); !errors.Is(err, illegalParameter) {
				t.Fatalf("dual limit reply: %v", err)
			}
		}
	}
}

func TestHelloPolicies(t *testing.T) {
	cfg := serverConfig(testKey)
	ch := clientHello{suites: []uint16{0xff, 0xae, 0xa8}}
	parsed, err := parseClientHello(ch.marshal())
	if err != nil || !parsed.ext.secure {
		t.Fatalf("SCSV: %v", err)
	}
	sh, err := cfg.negotiate(parsed)
	if err != nil || sh.suite != 0xa8 || !sh.ext.secure {
		t.Fatalf("SCSV reply %+v: %v", sh, err)
	}
	for _, id := range []uint16{0xff, 0xaa, 0xac, 0xb1, 0xffff, 0x1301, 0x8c, 0xb0} {
		if _, err = cfg.negotiate(clientHello{suites: []uint16{id}}); !errors.Is(err, handshakeFailure) {
			t.Fatalf("accepted %#x", id)
		}
	}
	cfg.CipherSuites = []uint16{0xae, 0xa8}
	cfg.RequireEncryptThenMAC = true
	sh, err = cfg.negotiate(parsed)
	if err != nil || sh.suite != 0xa8 {
		t.Fatal("required EtM must skip unprotected CBC")
	}
	cfg.RequireExtendedMasterSecret = true
	if _, err = cfg.negotiate(parsed); !errors.Is(err, handshakeFailure) {
		t.Fatal("EMS requirement")
	}
	cfg = clientConfig(testKey)
	offer := cfg.offer()
	for _, tc := range []struct {
		suite uint16
		ext   extensions
		want  error
	}{
		{0xa8, extensions{}, handshakeFailure},
		{0xa8, extensions{etm: true, secure: true}, illegalParameter},
		{0xb0, extensions{secure: true}, illegalParameter},
		{0xaa, extensions{secure: true}, illegalParameter},
		{0xa9, extensions{secure: true, mfl: 512}, unsupportedExtension},
		{0xae, extensions{secure: true, rsl: 512}, nil},
	} {
		if err = cfg.checkServer(offer, serverHello{suite: tc.suite, ext: tc.ext}); !errors.Is(err, tc.want) {
			t.Fatalf("%+v: %v", tc, err)
		}
	}
	offer.ext.mfl = 512
	if err = cfg.checkServer(offer, serverHello{suite: 0xa8, ext: extensions{secure: true, mfl: 1024}}); !errors.Is(err, illegalParameter) {
		t.Fatal("changed MFL")
	}
}

func TestConfig(t *testing.T) {
	if err := (*Config)(nil).validate(true); err == nil {
		t.Fatal("nil config")
	}
	if err := new(Config).validate(true); err == nil {
		t.Fatal("no lookup")
	}
	for i, cfg := range []*Config{
		{}, {PSK: make([]byte, 15)}, {PSK: make([]byte, 65)},
		{PSK: testKey, Identity: []byte{0xff}}, {PSK: testKey, Identity: make([]byte, maxHandshake-5)},
		{PSK: testKey, CipherSuites: []uint16{}}, {PSK: testKey, CipherSuites: []uint16{0xa8, 0xa8}},
		{PSK: testKey, CipherSuites: []uint16{0xb0}}, {PSK: testKey, CipherSuites: []uint16{0}},
		{PSK: testKey, MaxFragmentLength: -1}, {PSK: testKey, MaxFragmentLength: 513},
		{PSK: testKey, RecordSizeLimit: 63}, {PSK: testKey, RecordSizeLimit: 16385},
	} {
		if err := cfg.validate(false); err == nil {
			t.Errorf("invalid client %d", i)
		}
	}
	for _, n := range []int{-1, 0, 1, 15, 16, 32, 64, 65} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			cfg := serverConfig(testKey)
			cfg.PSKLength = n
			if (cfg.validate(true) == nil) != (n == 0 || n >= 16 && n <= 64) {
				t.Fatalf("PSKLength %d", n)
			}
		})
	}
	cfg := serverConfig(testKey)
	cfg.IdentityHint = make([]byte, maxHandshake-5)
	if err := cfg.validate(true); err == nil {
		t.Fatal("oversized hint")
	}
	for _, allow := range []bool{false, true} {
		c := clientConfig(testKey)
		c.AllowNULL = allow
		if slices.Contains(c.suites(), uint16(0xb0)) != allow {
			t.Fatal("NULL gating")
		}
	}
}

func TestClientCompressionMethods(t *testing.T) {
	for _, methods := range [][]byte{{1, 0}, {0, 1}, {1, 2}} {
		b := bareClient()
		b = append(b[:len(b)-2], byte(len(methods)))
		b = append(b, methods...)
		ch, err := parseClientHello(b)
		if slices.Contains(methods, 0) {
			if err != nil {
				t.Fatal(err)
			}
			sh, err := serverConfig(testKey).negotiate(ch)
			if err != nil || !bytes.Equal(sh.marshal(), bareServer()) {
				t.Fatalf("failed to select null for %x: %v", methods, err)
			}
		} else if !errors.Is(err, illegalParameter) {
			t.Fatalf("accepted methods %x: %v", methods, err)
		}
		for _, version := range []byte{1, 2} {
			b[1] = version
			if _, err := parseClientHello(b); !errors.Is(err, protocolVersion) {
				t.Fatalf("version 3.%d methods %x: %v", version, methods, err)
			}
		}
	}
}

func TestDefaultRecordLimitOffer(t *testing.T) {
	sc, cc := serverConfig(testKey), clientConfig(testKey)
	sc.RecordSizeLimit = 96
	s, c := handshakePair(t, sc, cc)
	if c.ConnectionState().RecordSizeLimit != 96 || s.ConnectionState().RecordSizeLimit != 16384 {
		t.Fatalf("limits client %d server %d", c.out.rsl, s.out.rsl)
	}
	cfg := clientConfig(testKey)
	cfg.MaxFragmentLength = 512
	ch := cfg.offer()
	if ch.ext.rsl != 0 || ch.ext.mfl != 512 {
		t.Fatalf("MFL-only offer %+v", ch.ext)
	}
	if err := cfg.checkServer(ch, serverHello{suite: 0xae, ext: extensions{secure: true, rsl: 512}}); !errors.Is(err, unsupportedExtension) {
		t.Fatalf("unsolicited RSL: %v", err)
	}
}
