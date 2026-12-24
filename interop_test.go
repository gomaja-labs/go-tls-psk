package tlspsk

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// All credentials in this file are public, synthetic test fixtures.
type peerSuite struct {
	id           uint16
	openssl, gnu string
}

var peerSuites = []peerSuite{
	{0x00a8, "PSK-AES128-GCM-SHA256", "AES-128-GCM:+AEAD"},
	{0x00a9, "PSK-AES256-GCM-SHA384", "AES-256-GCM:+AEAD"},
	{0x00ae, "PSK-AES128-CBC-SHA256", "AES-128-CBC:+SHA256"},
	{0x00af, "PSK-AES256-CBC-SHA384", "AES-256-CBC:+SHA384"},
	{0x00b0, "PSK-NULL-SHA256", "NULL:+SHA256"},
}

type peerCase struct {
	peerSuite
	size                          int
	noEtM, noEMS, rotate, mflOnly bool
}

func (pc peerCase) name() string {
	name := fmt.Sprintf("%04x/size%d/noEtM%t_noEMS%t_old%t", pc.id, pc.size, pc.noEtM, pc.noEMS, pc.rotate)
	if pc.mflOnly {
		name += "_MFL"
	}
	return name
}

func (pc peerCase) priority() string {
	priority := "NONE:+VERS-TLS1.2:+PSK:+" + pc.gnu + ":+COMP-NULL:+SIGN-ALL:+GROUP-ALL"
	if pc.noEtM {
		priority += ":%NO_ETM"
	}
	if pc.noEMS {
		priority += ":%NO_SESSION_HASH"
	}
	return priority
}

func (pc peerCase) opensslArgs() []string {
	args := []string{"-tls1_2", "-no_ticket", "-quiet", "-cipher", pc.openssl + ":@SECLEVEL=0"}
	if pc.noEtM {
		args = append(args, "-no_etm")
	}
	if pc.noEMS {
		args = append(args, "-no_ems")
	}
	return args
}

func requirePeer(t *testing.T, bin string) {
	t.Helper()
	if _, err := exec.LookPath(bin); err != nil {
		if os.Getenv("TLSPSK_REQUIRE_INTEROP") == "1" {
			t.Fatal(err)
		}
		t.Skipf("external peer unavailable: %v", err)
	}
}

type peerProcess struct {
	input          io.WriteCloser
	stdout, stderr bytes.Buffer
	done           chan struct{}
	err            error
}

func startPeer(t *testing.T, bin string, args ...string) *peerProcess {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	cmd := exec.CommandContext(ctx, bin, args...)
	// Let the TLS 1.1 rejection test reach our server even on systems
	// whose GnuTLS policy disables that version before ClientHello.
	cmd.Env = append(os.Environ(), "GNUTLS_SYSTEM_PRIORITY_FILE=/dev/null")
	peer := &peerProcess{done: make(chan struct{})}
	cmd.Stdout = &peer.stdout
	cmd.Stderr = &peer.stderr
	input, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	peer.input = input
	if err = cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	go func() {
		peer.err = cmd.Wait()
		close(peer.done)
	}()
	t.Cleanup(func() {
		cancel()
		_ = peer.input.Close()
		<-peer.done
		if t.Failed() {
			t.Logf("%s exit %v, stderr %s, stdout prefix %.512s", bin, peer.err, peer.stderr.String(), peer.stdout.String())
		}
	})
	return peer
}

// captureConn retains the exact inbound and outbound TCP byte streams.
// When requested, corrupt only the first protected application record.
type captureConn struct {
	net.Conn
	incoming, outgoing bytes.Buffer
	unread             []byte
	corrupt            func([]byte)
}

func (w *captureConn) Read(p []byte) (int, error) {
	if len(w.unread) == 0 {
		var header [5]byte
		if _, err := io.ReadFull(w.Conn, header[:]); err != nil {
			return 0, err
		}
		body := make([]byte, binary.BigEndian.Uint16(header[3:]))
		if _, err := io.ReadFull(w.Conn, body); err != nil {
			return 0, err
		}
		if header[0] == 23 && w.corrupt != nil {
			w.corrupt(body)
			w.corrupt = nil
		}
		w.unread = append(header[:], body...)
		w.incoming.Write(w.unread)
	}
	n := copy(p, w.unread)
	w.unread = w.unread[n:]
	return n, nil
}

func (w *captureConn) Write(p []byte) (int, error) {
	n, err := w.Conn.Write(p)
	w.outgoing.Write(p[:n])
	return n, err
}

func capture(t *testing.T, raw net.Conn) *captureConn {
	t.Helper()
	t.Cleanup(func() { _ = raw.Close() })
	if err := raw.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return &captureConn{Conn: raw}
}

func records(t *testing.T, stream []byte, check func(byte, []byte)) {
	t.Helper()
	for len(stream) > 0 {
		if len(stream) < 5 {
			t.Fatal("truncated record header")
		}
		size := int(binary.BigEndian.Uint16(stream[3:5]))
		if size == 0 || size > len(stream)-5 {
			t.Fatalf("invalid record length %d", size)
		}
		check(stream[0], stream[5:5+size])
		stream = stream[5+size:]
	}
}

// Recover TLSPlaintext.length from the wire independently of traffic.open.
// CBC's last decrypted octet gives the padding length. The explicit IV
// and full MAC both count as expansion, regardless of encryption order.
func checkWire(t *testing.T, stream []byte, keys *traffic, limit, total int, local bool) {
	t.Helper()
	count, sum := 0, 0
	var seq uint64
	records(t, stream, func(typ byte, body []byte) {
		if typ != 23 {
			return
		}
		count++
		seq++
		n := len(body)
		switch keys.suite.id {
		case 0xa8, 0xa9:
			if n < 24 {
				t.Fatal("short GCM record")
			}
			if local && binary.BigEndian.Uint64(body) != seq {
				t.Fatal("non-monotonic local nonce")
			}
			n -= 24
		case 0xae, 0xaf:
			mac := 32
			if keys.suite.id == 0xaf {
				mac = 48
			}
			end := len(body)
			if keys.etm {
				end -= mac
			}
			if end < 32 || end%16 != 0 {
				t.Fatal("short or misaligned CBC record")
			}
			var last [aes.BlockSize]byte
			cipher.NewCBCDecrypter(keys.block, body[end-32:end-16]).CryptBlocks(last[:], body[end-16:end])
			n -= 16 + mac + int(last[15]) + 1
		case 0xb0:
			n -= 32
		default:
			t.Fatalf("unexpected suite %04x", keys.suite.id)
		}
		if n < 1 || n > limit {
			t.Fatalf("record %d: wire %d, plaintext %d, limit %d", count, len(body), n, limit)
		}
		sum += n
	})
	if sum != total || count < (total+limit-1)/limit {
		t.Fatalf("captured %d bytes in %d records, want %d with limit %d", sum, count, total, limit)
	}
}

func payload(label string) []byte {
	var b bytes.Buffer
	for i := range 160 {
		fmt.Fprintf(&b, "%-120s%07d\n", label, i)
	}
	return b.Bytes()
}

func checkState(t *testing.T, c *Conn, pc peerCase, wantIndex int, rsl bool) {
	t.Helper()
	st := c.ConnectionState()
	wantEtM := (pc.id == 0xae || pc.id == 0xaf) && !pc.noEtM
	if !st.HandshakeComplete || st.Version != 0x0303 || st.CipherSuite != pc.id || st.KeyIndex != wantIndex ||
		!bytes.Equal(st.Identity, testID) || st.ExtendedMasterSecret == pc.noEMS || st.EncryptThenMAC != wantEtM {
		t.Fatalf("unexpected %s state %+v", pc.name(), st)
	}
	if rsl {
		if st.RecordSizeLimit != pc.size || st.MaxFragmentLength != 0 {
			t.Fatalf("RSL negotiation %+v, want %d", st, pc.size)
		}
	} else if st.MaxFragmentLength != pc.size {
		t.Fatalf("MFL negotiation %+v, want %d", st, pc.size)
	}
}

func newLocalListener(t *testing.T) *net.TCPListener {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	if err = l.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return l
}

func (pc peerCase) externalClient(t *testing.T, gnu bool, addr, id string, key []byte) *peerProcess {
	t.Helper()
	if gnu {
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatal(err)
		}
		args := []string{"--priority", pc.priority(), "--noticket", "--pskusername", id, "--pskkey", hex.EncodeToString(key), "--port", port, "--logfile", filepath.Join(t.TempDir(), "client.log")}
		if pc.size != 0 {
			args = append(args, "--recordsize", strconv.Itoa(pc.size))
		}
		return startPeer(t, "gnutls-cli", append(args, "127.0.0.1")...)
	}
	args := append([]string{"s_client", "-connect", addr, "-noservername", "-psk_identity", id, "-psk", hex.EncodeToString(key)}, pc.opensslArgs()...)
	if pc.size != 0 {
		args = append(args, "-maxfraglen", strconv.Itoa(pc.size))
	}
	return startPeer(t, "openssl", args...)
}

func (pc peerCase) goServer(t *testing.T, gnu bool) {
	l := newLocalListener(t)
	key, index := testKey, 0
	if pc.rotate {
		key, index = oldKey, 1
	}
	peer := pc.externalClient(t, gnu, l.Addr().String(), string(testID), key)
	raw, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	w := capture(t, raw)
	cfg := serverConfig(testKey, oldKey)
	cfg.CipherSuites = []uint16{pc.id}
	cfg.AllowNULL = pc.id == 0xb0
	if gnu && pc.size != 0 {
		cfg.RecordSizeLimit = pc.size
	}
	if pc.rotate {
		cfg.IdentityHint = []byte("rotation")
	}
	c := Server(w, cfg)
	if err = c.HandshakeContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	checkState(t, c, pc, index, gnu && pc.size != 0)
	in, out := payload("toward Go"), payload("from Go")
	// gnutls-cli issues one send per stdin read. Pace reduced-RSL
	// input so a short send cannot discard the rest of the test stream.
	// Related short-write handling: https://gitlab.com/gnutls/gnutls/-/issues/1484
	got := make([]byte, len(in))
	chunk := len(in)
	if gnu && pc.size != 0 {
		chunk = pc.size
	}
	for start := 0; start < len(in); start += chunk {
		end := min(start+chunk, len(in))
		sent := make(chan error, 1)
		go func() { _, e := peer.input.Write(in[start:end]); sent <- e }()
		if n, readErr := io.ReadFull(c, got[start:end]); readErr != nil {
			t.Fatalf("read %d/%d bytes: %v", start+n, len(in), readErr)
		}
		if err = <-sent; err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(got, in) {
		t.Fatal("inbound data mismatch")
	}
	if _, err = c.Write(out); err != nil {
		t.Fatal(err)
	}
	checkWire(t, w.incoming.Bytes(), c.in.keys, c.in.limit(true), len(in), false)
	checkWire(t, w.outgoing.Bytes(), c.out.keys, c.out.limit(true), len(out), true)
	if err = c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	<-peer.done
	if peer.err != nil {
		t.Fatal(peer.err)
	}
	if !bytes.Equal(peer.stdout.Bytes(), out) {
		t.Fatalf("external client received %d bytes, want %d", peer.stdout.Len(), len(out))
	}
	_ = c.Close()
}

func (pc peerCase) externalServer(t *testing.T, gnu bool, addr string) *peerProcess {
	t.Helper()
	key := hex.EncodeToString(testKey)
	if gnu {
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(t.TempDir(), "psk.txt")
		if err = os.WriteFile(file, []byte(string(testID)+":"+key+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--quiet", "--echo", "--nodb", "--noticket", "--disable-client-cert", "--pskpasswd", file, "--priority", pc.priority(), "--port", port}
		if pc.size != 0 {
			args = append(args, "--recordsize", strconv.Itoa(pc.size))
		}
		return startPeer(t, "gnutls-serv", args...)
	}
	args := []string{"s_server", "-accept", addr, "-nocert", "-no_cache", "-rev", "-naccept", "1", "-psk", key, "-psk_identity", string(testID), "-psk_hint", "test-hint"}
	return startPeer(t, "openssl", append(args, pc.opensslArgs()...)...)
}

func dialPeer(t *testing.T, addr string, p *peerProcess) net.Conn {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.DialTimeout("tcp4", addr, 250*time.Millisecond)
		if err == nil {
			return c
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		select {
		case <-p.done:
			t.Fatalf("peer stopped before accept: %v", p.err)
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func (pc peerCase) goClient(t *testing.T, gnu bool) {
	l := newLocalListener(t)
	addr := l.Addr().String()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	peer := pc.externalServer(t, gnu, addr)
	w := capture(t, dialPeer(t, addr, peer))
	cfg := clientConfig(testKey)
	cfg.CipherSuites = []uint16{pc.id}
	cfg.AllowNULL = pc.id == 0xb0
	if gnu && !pc.mflOnly {
		cfg.RecordSizeLimit = pc.size
	} else {
		cfg.MaxFragmentLength = pc.size
	}
	c := Client(w, cfg)
	if err := c.HandshakeContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	checkState(t, c, pc, 0, gnu && !pc.mflOnly && pc.size != 0)
	out := payload("go client")
	want := bytes.Clone(out)
	if !gnu {
		// OpenSSL -rev reverses each line, excluding its LF.
		for i := 0; i < len(want); i += 128 {
			for j := range 63 {
				want[i+j], want[i+126-j] = want[i+126-j], want[i+j]
			}
		}
	}
	if _, err := c.Write(out); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(want))
	if n, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("read %d bytes: %v", n, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("echo mismatch: %.150q want %.150q", got, want)
	}
	checkWire(t, w.incoming.Bytes(), c.in.keys, c.in.limit(true), len(want), false)
	checkWire(t, w.outgoing.Bytes(), c.out.keys, c.out.limit(true), len(out), true)
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
}

func interopCases(s peerSuite, gnu, goServer bool) []peerCase {
	var cases []peerCase
	for _, n := range []int{0, 512, 1024, 2048, 4096} {
		for _, noEMS := range []bool{false, true} {
			for _, noEtM := range []bool{false, true} {
				if noEtM && s.id != 0xae && s.id != 0xaf {
					continue
				}
				pc := peerCase{peerSuite: s, size: n, noEMS: noEMS, noEtM: noEtM}
				cases = append(cases, pc)
				if gnu && !goServer && n != 0 {
					pc.mflOnly = true
					cases = append(cases, pc)
				}
				if goServer && n == 0 {
					pc.rotate = true
					cases = append(cases, pc)
				}
			}
		}
	}
	return cases
}

func TestInterop(t *testing.T) {
	for _, impl := range []struct {
		name, bin   string
		gnu, server bool
	}{
		{"OpenSSLClient", "openssl", false, true},
		{"OpenSSLServer", "openssl", false, false},
		{"GnuTLSClient", "gnutls-cli", true, true},
		{"GnuTLSServer", "gnutls-serv", true, false},
	} {
		t.Run(impl.name, func(t *testing.T) {
			requirePeer(t, impl.bin)
			for _, s := range peerSuites {
				for _, pc := range interopCases(s, impl.gnu, impl.server) {
					t.Run(pc.name(), func(t *testing.T) {
						if impl.server {
							pc.goServer(t, impl.gnu)
						} else {
							pc.goClient(t, impl.gnu)
						}
					})
				}
			}
		})
	}
}

func TestInteropReject(t *testing.T) {
	for _, gnu := range []bool{false, true} {
		bin := "openssl"
		if gnu {
			bin = "gnutls-cli"
		}
		t.Run(bin, func(t *testing.T) {
			requirePeer(t, bin)
			for _, tc := range []struct {
				name string
				pc   peerCase
				want AlertError
			}{
				{"unknown", peerCase{peerSuite: peerSuites[0]}, 51},
				{"unknown-explicit", peerCase{peerSuite: peerSuites[0]}, 115},
				{"wrong", peerCase{peerSuite: peerSuites[0]}, 51},
				{"wrong-CBC", peerCase{peerSuite: peerSuites[3], noEtM: true}, 51},
				{"NULL-disabled", peerCase{peerSuite: peerSuites[4]}, 40},
				{"EMS-required", peerCase{peerSuite: peerSuites[0], noEMS: true}, 40},
				{"EtM-required", peerCase{peerSuite: peerSuites[2], noEtM: true}, 40},
				{"identity-EMS", peerCase{peerSuite: peerSuites[1], noEMS: true}, 51},
				{"identity-EtM", peerCase{peerSuite: peerSuites[2], noEtM: true}, 51},
				{"RSA-PSK", peerCase{peerSuite: peerSuite{0xac, "RSA-PSK-AES128-GCM-SHA256", "AES-128-GCM:+AEAD"}}, 40},
				{"DHE-PSK", peerCase{peerSuite: peerSuite{0xaa, "DHE-PSK-AES128-GCM-SHA256", "AES-128-GCM:+AEAD"}}, 40},
				{"TLS11", peerCase{peerSuite: peerSuite{0x8c, "PSK-AES128-CBC-SHA", "AES-128-CBC:+SHA1"}}, 70},
			} {
				t.Run(tc.name, func(t *testing.T) {
					cfg := serverConfig(testKey, oldKey)
					l := newLocalListener(t)
					key, id := testKey, string(testID)
					switch tc.name {
					case "unknown", "unknown-explicit":
						id = "missing"
						cfg.SendUnknownPSKIdentityAlert = tc.want == 115
					case "wrong", "wrong-CBC":
						key = []byte("wrong-key-for-01")
					case "identity-EMS", "identity-EtM":
						cfg.LookupPSK = func(context.Context, []byte) (PSKResult, error) {
							return PSKResult{Keys: [][]byte{testKey}, RequireEMS: tc.name == "identity-EMS", RequireEtM: tc.name == "identity-EtM"}, nil
						}
					case "EMS-required":
						cfg.RequireExtendedMasterSecret = true
					case "EtM-required":
						cfg.RequireEncryptThenMAC = true
					}
					addr := l.Addr().String()
					if tc.name == "TLS11" || tc.name == "DHE-PSK" || tc.name == "RSA-PSK" {
						if gnu {
							_, port, err := net.SplitHostPort(addr)
							if err != nil {
								t.Fatal(err)
							}
							priority := tc.pc.priority()
							if tc.name == "TLS11" {
								priority = strings.Replace(priority, "TLS1.2", "TLS1.1", 1)
							} else {
								priority = strings.Replace(priority, "+PSK:", "+"+tc.name+":", 1)
							}
							startPeer(t, bin, "--priority", priority, "--pskusername", id, "--pskkey", hex.EncodeToString(key), "--port", port, "127.0.0.1")
						} else {
							version := "-tls1_2"
							if tc.name == "TLS11" {
								version = "-tls1_1"
							}
							startPeer(t, bin, "s_client", "-connect", addr, version, "-cipher", tc.pc.openssl+":@SECLEVEL=0", "-psk_identity", id, "-psk", hex.EncodeToString(key))
						}
					} else {
						tc.pc.externalClient(t, gnu, addr, id, key)
					}
					raw, err := l.Accept()
					if err != nil {
						t.Fatal(err)
					}
					w := capture(t, raw)
					c := Server(w, cfg)
					err = c.Handshake()
					if !errors.Is(err, tc.want) || c.ConnectionState().HandshakeComplete {
						t.Fatalf("handshake %v, want %v", err, tc.want)
					}
					checkFatal(t, w.outgoing.Bytes(), nil, tc.want)
				})
			}
		})
	}
}

func checkFatal(t *testing.T, wire []byte, keys *traffic, want AlertError) {
	t.Helper()
	alerts := 0
	records(t, wire, func(typ byte, p []byte) {
		if typ != 21 {
			return
		}
		alerts++
		if keys != nil {
			var err error
			p, err = keys.open(typ, p)
			if err != nil {
				t.Fatal(err)
			}
		}
		if !bytes.Equal(p, []byte{2, byte(want)}) {
			t.Fatalf("wire alert %x, want fatal %d", p, want)
		}
	})
	if alerts != 1 {
		t.Fatalf("saw %d fatal alerts", alerts)
	}
}

func TestInteropBadRecord(t *testing.T) {
	for _, gnu := range []bool{false, true} {
		bin := "openssl"
		if gnu {
			bin = "gnutls-cli"
		}
		t.Run(bin, func(t *testing.T) {
			requirePeer(t, bin)
			for _, tc := range []struct {
				name   string
				idx    int
				noEtM  bool
				offset int
			}{
				{"GCM-tag", 0, false, 1},
				{"EtM-ciphertext", 2, false, 33},
				{"EtM-tag", 3, false, 1},
				{"CBC-MAC", 2, true, 1},
				{"CBC-padding", 3, true, 17},
				{"NULL-MAC", 4, false, 1},
			} {
				t.Run(tc.name, func(t *testing.T) {
					l := newLocalListener(t)
					pc := peerCase{peerSuite: peerSuites[tc.idx], noEtM: tc.noEtM}
					peer := pc.externalClient(t, gnu, l.Addr().String(), string(testID), testKey)
					raw, err := l.Accept()
					if err != nil {
						t.Fatal(err)
					}
					w := capture(t, raw)
					w.corrupt = func(p []byte) {
						pos := len(p) - tc.offset
						if tc.name == "CBC-MAC" {
							pos = 0
						} // Flip the first plaintext byte via the IV.
						if pos < 0 {
							t.Fatal("short test record")
						}
						p[pos] ^= 1
					}
					cfg := serverConfig(testKey)
					cfg.AllowNULL = tc.idx == 4
					c := Server(w, cfg)
					if err = c.Handshake(); err != nil {
						t.Fatal(err)
					}
					checkState(t, c, pc, 0, false)
					keys := *c.out.keys
					keys.mac = bytes.Clone(keys.mac)
					// The independent reader must not share mutable record state.
					keys.auth, keys.enc, keys.dec = nil, nil, nil
					defer keys.erase()
					if _, err = peer.input.Write([]byte("test record\n")); err != nil {
						t.Fatal(err)
					}
					if n, err := c.Read(make([]byte, 64)); n != 0 || !errors.Is(err, AlertError(20)) {
						t.Fatalf("read (%d, %v)", n, err)
					}
					if w.corrupt != nil {
						t.Fatal("no record modified")
					}
					checkFatal(t, w.outgoing.Bytes(), &keys, 20)
				})
			}
		})
	}
}

func TestInteropClientPolicy(t *testing.T) {
	for _, gnu := range []bool{false, true} {
		bin := "openssl"
		if gnu {
			bin = "gnutls-serv"
		}
		t.Run(bin, func(t *testing.T) {
			requirePeer(t, bin)
			for _, mode := range []string{"require-EMS", "require-EtM", "NULL-disabled", "wrong-key"} {
				t.Run(mode, func(t *testing.T) {
					l := newLocalListener(t)
					addr := l.Addr().String()
					if err := l.Close(); err != nil {
						t.Fatal(err)
					}
					pc := peerCase{peerSuite: peerSuites[2]}
					cfg := clientConfig(testKey)
					switch mode {
					case "require-EMS":
						pc.noEMS = true
						cfg.RequireExtendedMasterSecret = true
					case "require-EtM":
						pc.noEtM = true
						cfg.RequireEncryptThenMAC = true
					case "NULL-disabled":
						pc.peerSuite = peerSuites[4]
					case "wrong-key":
						cfg.PSK = oldKey
					}
					peer := pc.externalServer(t, gnu, addr)
					w := capture(t, dialPeer(t, addr, peer))
					c := Client(w, cfg)
					err := c.Handshake()
					var a AlertError
					if !errors.As(err, &a) || c.ConnectionState().HandshakeComplete {
						t.Fatalf("expected TLS alert, received %v", err)
					}
					if strings.HasPrefix(mode, "require-") {
						if a != 40 {
							t.Fatalf("expected handshake failure, got %v", err)
						}
						checkFatal(t, w.outgoing.Bytes(), nil, 40)
					}
				})
			}
		})
	}
}

func TestInteropKeyLengths(t *testing.T) {
	for _, gnu := range []bool{false, true} {
		bin := "openssl"
		if gnu {
			bin = "gnutls-cli"
		}
		t.Run(bin, func(t *testing.T) {
			requirePeer(t, bin)
			for _, n := range []int{30, 31, 32, 62, 63, 64} {
				for _, s := range peerSuites[:2] {
					t.Run(fmt.Sprintf("%04x/%d", s.id, n), func(t *testing.T) {
						l := newLocalListener(t)
						key := bytes.Repeat([]byte{byte(n)}, n)
						pc := peerCase{peerSuite: s}
						peer := pc.externalClient(t, gnu, l.Addr().String(), string(testID), key)
						raw, err := l.Accept()
						if err != nil {
							t.Fatal(err)
						}
						cfg := serverConfig(bytes.Repeat([]byte{0x77}, n), key)
						cfg.PSKLength = n
						c := Server(capture(t, raw), cfg)
						if err = c.Handshake(); err != nil {
							t.Fatal(err)
						}
						checkState(t, c, pc, 1, false)
						if _, err = c.Write(testID); err != nil {
							t.Fatal(err)
						}
						if err = c.CloseWrite(); err != nil {
							t.Fatal(err)
						}
						<-peer.done
						if peer.err != nil || !bytes.Equal(peer.stdout.Bytes(), testID) {
							t.Fatalf("external client: %v, %d bytes", peer.err, peer.stdout.Len())
						}
						_ = c.Close()
					})
				}
			}
		})
	}
}
