package tlspsk

import (
	"fmt"
	"io"
)

// AlertError is a TLS alert description. Use errors.As to inspect a
// protocol failure. A remote alert is wrapped with its origin.
type AlertError uint8

// TLS 1.2 alert descriptions, RFC 9846 §6 and RFC 4279 §6.
const (
	closeNotify          AlertError = 0
	unexpectedMessage    AlertError = 10
	badRecordMAC         AlertError = 20
	recordOverflow       AlertError = 22
	handshakeFailure     AlertError = 40
	illegalParameter     AlertError = 47
	decodeError          AlertError = 50
	decryptError         AlertError = 51
	protocolVersion      AlertError = 70
	internalError        AlertError = 80
	unsupportedExtension AlertError = 110
	unknownPSKIdentity   AlertError = 115
)

func (a AlertError) Error() string {
	switch a {
	case closeNotify:
		return "tlspsk: close_notify"
	case unexpectedMessage:
		return "tlspsk: unexpected_message"
	case badRecordMAC:
		return "tlspsk: bad_record_mac"
	case recordOverflow:
		return "tlspsk: record_overflow"
	case handshakeFailure:
		return "tlspsk: handshake_failure"
	case illegalParameter:
		return "tlspsk: illegal_parameter"
	case decodeError:
		return "tlspsk: decode_error"
	case decryptError:
		return "tlspsk: decrypt_error"
	case protocolVersion:
		return "tlspsk: protocol_version"
	case internalError:
		return "tlspsk: internal_error"
	case unsupportedExtension:
		return "tlspsk: unsupported_extension"
	case unknownPSKIdentity:
		return "tlspsk: unknown_psk_identity"
	default:
		return fmt.Sprintf("tlspsk: alert %d", uint8(a))
	}
}

// TLS 1.2 alert framing (historical RFC 5246 §§6.2.1, 7.2). Retain only
// an unmatched level across records and read timeouts. Stop at the first
// terminal alert, even when the record contains more messages.
// At most 16 recognized warnings may arrive consecutively. A decoded
// non-alert record (even empty application data) resets the count.
func (c *Conn) consumeAlerts(p []byte) error {
	const maxWarnings = 16
	for _, b := range p {
		if c.alertLevel == 0 {
			if b != 1 && b != 2 {
				return decodeError
			}
			c.alertLevel = b
			continue
		}
		level := c.alertLevel
		c.alertLevel = 0
		if level == 1 {
			switch AlertError(b) {
			case closeNotify:
				c.peerClosed.Store(true)
				return io.EOF
			case 90, 100: // user_canceled, no_renegotiation
				c.warnings++
				if c.warnings > maxWarnings {
					return unexpectedMessage
				}
				continue
			}
		}
		return fmt.Errorf("remote error: %w", AlertError(b))
	}
	return nil
}

// A non-alert record cannot interrupt a fragmented alert.
func (c *Conn) finishAlerts() error {
	if c.alertLevel != 0 {
		return unexpectedMessage
	}
	c.warnings = 0
	return nil
}
