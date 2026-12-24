package tlspsk

import (
	"bytes"
	"fmt"
	"net"
	"testing"
)

// Measure both roles on a fresh stream, including key rotation on the server.
// Close the pipe directly to keep the close_notify exchange out of the sample.
func BenchmarkHandshake(b *testing.B) {
	sc, cc := serverConfig(testKey, oldKey), clientConfig(testKey)
	b.ReportAllocs()
	for b.Loop() {
		left, right := net.Pipe()
		server, client := Server(left, sc), Client(right, cc)
		done := make(chan error, 1)
		go func() { done <- server.Handshake() }()
		clientErr := client.Handshake()
		serverErr := <-done
		_ = left.Close()
		_ = right.Close()
		server.erase()
		client.erase()
		if clientErr != nil || serverErr != nil {
			b.Fatalf("client %v, server %v", clientErr, serverErr)
		}
	}
}

// Measure a full-sized write and read on an established stream. The first
// round trip grows both directional buffers and the synthetic transport.
func BenchmarkRecordRoundTrip(b *testing.B) {
	for _, s := range supported {
		for _, etm := range []bool{false, true} {
			if etm && !s.cbc() {
				continue
			}
			b.Run(fmt.Sprintf("%04x/EtM=%t", s.id, etm), func(b *testing.B) {
				raw := script(nil)
				c := Client(raw, nil)
				c.state.Store(&ConnectionState{HandshakeComplete: true})
				c.in.keys = testTraffic(b, s, etm)
				c.out.keys = testTraffic(b, s, etm)
				defer c.erase()
				src := bytes.Repeat([]byte{0xab}, maxPlaintext)
				dst := make([]byte, len(src))
				roundTrip := func() {
					raw.out.Reset()
					if n, err := c.Write(src); err != nil || n != len(src) {
						b.Fatalf("wrote %d bytes: %v", n, err)
					}
					raw.Reader.Reset(raw.out.Bytes())
					if n, err := c.Read(dst); err != nil || n != len(src) {
						b.Fatalf("read %d bytes: %v", n, err)
					}
				}
				roundTrip()
				b.SetBytes(int64(len(src)))
				b.ReportAllocs()
				for b.Loop() {
					roundTrip()
				}
				if !bytes.Equal(src, dst) {
					b.Fatal("record changed in transit")
				}
			})
		}
	}
}
