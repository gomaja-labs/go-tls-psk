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

func peerAlert(p []byte) error {
	if len(p) != 2 || (p[0] != 1 && p[0] != 2) {
		return decodeError
	}
	if p[0] == 1 && AlertError(p[1]) == closeNotify {
		return io.EOF
	}
	return fmt.Errorf("remote error: %w", AlertError(p[1]))
}
