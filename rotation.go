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
	match, err := h.verifyClients(choices, count)
	if err != nil {
		return err
	}
	subtle.WithDataIndependentTiming(func() {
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
func (h *handshaker) verifyClients(choices [2]*schedule, count int) ([2]int, error) {
	var received [2][finishedSize]byte
	defer clear(received[:])
	var used [2]int
	var ok [2]int
	for i := range ok {
		ok[i] = subtle.ConstantTimeLessOrEq(i+1, count)
	}
	// Every handshake record must advance Finished. Between fragments,
	// consumeAlerts bounds consecutive warnings and any partial alert.
	for {
		typ, wire, err := h.c.peekWire(choices[0].client, finishedSize)
		if err != nil {
			return ok, err
		}
		if typ == recordAlert {
			err = h.openClientAlert(choices, &ok, wire)
			h.c.discardWire(wire)
			if err != nil {
				return ok, err
			}
			if ok[0]|ok[1] == 0 {
				break
			}
			continue
		}
		if typ != recordHandshake {
			h.c.discardWire(wire)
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
		h.c.discardWire(wire)
		if ok[0]|ok[1] != 0 {
			if err := h.c.finishAlerts(); err != nil {
				return ok, err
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

// Authenticate both slots before interpreting an alert (historical RFC
// 5246 §§6.2.1, 7.2). Only a real slot that authenticated every preceding
// fragment can supply bytes. Duplicate keys must count each warning once.
func (h *handshaker) openClientAlert(choices [2]*schedule, ok *[2]int, wire []byte) error {
	var payload []byte
	for i, k := range choices {
		p, err := k.client.open(recordAlert, wire)
		if err != nil {
			ok[i] = 0
		}
		if ok[i] == 1 && payload == nil {
			payload = p
		} else {
			clear(p)
		}
	}
	if ok[0]|ok[1] == 0 {
		return nil // Both slots still reach the Finished comparison.
	}
	defer clear(payload)
	if len(payload) > min(h.c.in.limit(true), maxFinishedAlert) {
		return recordOverflow
	}
	if len(payload) == 0 {
		return unexpectedMessage
	}
	return h.c.consumeAlerts(payload)
}
