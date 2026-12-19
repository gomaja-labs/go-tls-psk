package tlspsk

import (
	"crypto/rand"
	"crypto/subtle"
)

func (h *handshaker) authorized(r PSKResult) bool {
	s := suiteByID(h.sh.suite)
	if r.RequireEMS && !h.sh.ext.ems {
		return false
	}
	if r.RequireEtM && s.cbc() && !h.sh.ext.etm {
		return false
	}
	return s.keyLen != 0 || r.AllowNULL == nil || *r.AllowNULL
}

// The server sends no keyed data until the client proves possession.
// Always run both schedules, including dummy slots, on the same records.
// A dummy is never eligible for acceptance, even if its value matched.
// RFC 4279 §2 permits hiding unknown identities behind decrypt_error.
func (h *handshaker) acceptFinished(result PSKResult, lookupErr error) error {
	cfg := h.c.cfg
	count := len(result.Keys)
	if lookupErr != nil || count > 2 {
		count = 0
	}
	for i := 0; i < count; i++ {
		n := len(result.Keys[i])
		if !validPSK(n) || (cfg.PSKLength != 0 && n != cfg.PSKLength) {
			count = 0
		}
	}
	var choices [2]*schedule
	for i := range choices {
		var key [maxKey]byte
		rand.Read(key[:])
		n := max(minKey, cfg.PSKLength)
		if i < count {
			n = copy(key[:], result.Keys[i])
		}
		k, err := derive(h.ch, h.sh, key[:n], h.transcript)
		clear(key[:])
		if err != nil {
			return internalError
		}
		choices[i] = k
		defer k.erase()
	}
	match, err := h.verifyClients(choices)
	if err != nil {
		return err
	}
	subtle.WithDataIndependentTiming(func() {
		for i := range match {
			match[i] &= subtle.ConstantTimeLessOrEq(i+1, count)
		}
		h.index = subtle.ConstantTimeSelect(match[0], 0, 1)
	})
	if count == 0 && cfg.SendUnknownPSKIdentityAlert && lookupErr == nil && len(result.Keys) == 0 {
		return unknownPSKIdentity
	}
	if match[0]|match[1] != 1 || !h.authorized(result) {
		return decryptError
	}
	k := choices[h.index]
	h.c.in.keys = k.client
	k.client = nil
	return h.sendFinished(&k.server, k.serverFinished[:])
}

// verifyClients consumes each encrypted record once. An authenticated
// partial Finished may require another record. Even a failed record open
// reaches the fixed-size verify_data comparison for both candidates.
func (h *handshaker) verifyClients(choices [2]*schedule) ([2]int, error) {
	var received [2][finishedSize]byte
	defer clear(received[:])
	var used [2]int
	ok := [2]int{1, 1}
	for range finishedSize {
		typ, wire, err := h.c.readWire(choices[0].client, finishedSize)
		if err != nil {
			return ok, err
		}
		if typ != recordHandshake {
			return ok, unexpectedMessage
		}
		more := false
		for i, k := range choices {
			p, err := k.client.open(typ, wire)
			if err != nil || len(p) == 0 || len(p) > finishedSize-used[i] {
				ok[i] = 0
			} else {
				used[i] += copy(received[i][used[i]:], p)
				if checkFinishedHeader(received[i][:used[i]]) != nil {
					ok[i] = 0
				}
			}
			clear(p)
			if ok[i] == 1 && used[i] < finishedSize {
				more = true
			}
		}
		if !more {
			break
		}
	}
	subtle.WithDataIndependentTiming(func() {
		for i, k := range choices {
			ok[i] &= subtle.ConstantTimeEq(int32(used[i]), finishedSize)
			ok[i] &= subtle.ConstantTimeCompare(received[i][:], k.clientFinished[:])
		}
	})
	return ok, nil
}
