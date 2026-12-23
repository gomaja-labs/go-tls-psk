package tlspsk

import (
	"bytes"
	"fmt"
	"testing"
)

// Measure one full-sized application write and read, including framing.
// Feed the emitted record back to a reader with matching synthetic keys.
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
				b.SetBytes(int64(len(src)))
				b.ReportAllocs()
				for b.Loop() {
					raw.out.Reset()
					if _, err := c.Write(src); err != nil {
						b.Fatal(err)
					}
					raw.Reader.Reset(raw.out.Bytes())
					if n, err := c.Read(dst); err != nil || n != len(src) {
						b.Fatalf("read %d bytes: %v", n, err)
					}
				}
				if !bytes.Equal(src, dst) {
					b.Fatal("record changed in transit")
				}
			})
		}
	}
}
