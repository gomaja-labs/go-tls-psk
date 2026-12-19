# TLS 1.2 PSK implementation notes

## Scope and version policy

This package implements one existing TLS 1.2 profile. [RFC 9846 §1.4 and Appendices D–E](https://www.rfc-editor.org/rfc/rfc9846.html#appendix-D) govern the current TLS 1.2 compatibility rules. RFC 9846 obsoletes RFC 5246 and RFC 7627. References to their sections below locate the original TLS 1.2 encodings and formulas retained for interoperability. The terms *preliminary secret*, *main secret* and *extended main secret* replace the older names. The PRF label bytes stay unchanged. The Go API retains `ExtendedMasterSecret`.

[RFC 9851 §§1, 4](https://www.rfc-editor.org/rfc/rfc9851.html) freezes TLS 1.2 feature development with narrow exceptions. [RFC 9852 §§4–5](https://www.rfc-editor.org/rfc/rfc9852.html#section-4) requires TLS 1.3 for new protocols. This package cannot negotiate TLS 1.3, DTLS or versions below TLS 1.2.

The device profile targets [GlobalPlatform Amendment B v1.1.3 §3.3.2](https://globalplatform.org/specs-library/remote-application-management-over-http-amendment-b/) and [GSMA SGP.02 v4.3 §2.4.4.1](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2023/02/SGP.02-v4.3.pdf#page=38). GlobalPlatform also publishes v1.2 with TLS 1.3 support. The following boundaries matter for deployments.

- SGP.02 §2.4.4.1.1 requires at least one of the AES-128 GCM or CBC suites below and at least 128 bits of PSK entropy. Length checks cannot establish entropy. Use independently provisioned random keys. Keep NULL disabled.
- The application encodes the profile's PSK-ID, such as a hexadecimal TLV string, before handing it to the TLS client. It also controls provisioning, prevents parallel sessions for the same device under §2.4.4.1.3, and implements the remote administration protocol above TLS.
- Each endpoint sends an empty session ID. It discards bounded peer session IDs, offers no tickets and maintains no session cache. A peer may assign an ID during a full handshake. There is no abbreviated handshake path.
- The package omits certificates, compression other than the null method, and renegotiation. It makes no claim to implement the complete card, HTTPS or IoT application profiles.

## Handshake

| Rule | Implementation and source |
| --- | --- |
| Version | [RFC 8996 §§4–5](https://www.rfc-editor.org/rfc/rfc8996.html#section-4), [RFC 9846 §4.3.1 and Appendix E.2](https://www.rfc-editor.org/rfc/rfc9846.html#appendix-E.2), [verified EID 9040](https://errata.rfc-editor.org/eid9040/). Use `supported_versions` if present. Otherwise require `0x0303` in the ClientHello body. Ignore the initial ClientHello record version. Accept a plaintext server alert with record version `0x0301` before ServerHello. This profile requires `0x0303` from ServerHello onward. |
| Compression | RFC 9846 §4.2.2 and historical RFC 5246 §7.4.1.2 allow a TLS 1.2 client to list other methods alongside null. Select only null per RFC 9325 §3.3. |
| Key exchange | [RFC 4279 §2](https://www.rfc-editor.org/rfc/rfc4279.html#section-2). ServerHello, optional ServerKeyExchange with hint, then ServerHelloDone. ClientKeyExchange carries a length-prefixed identity. Each side sends a distinct ChangeCipherSpec record before its protected Finished. |
| Identity | [RFC 4279 §§5.1–5.3 and 7](https://www.rfc-editor.org/rfc/rfc4279.html#section-5.1). Validate UTF-8. Leave application-specific normalization to the caller. Clients ignore the opaque hint. Both identity and hint are public. Plain PSK lacks forward secrecy. |
| Transcript | TLS 1.2 wire definitions in historical RFC 5246 §§4.3, 7.3, 7.4.9, with verified EIDs 3122, 4507 and 4750. Hash complete handshake messages including type and uint24 length, excluding record headers and ChangeCipherSpec. Reassemble fragmented headers and bodies. Reject extra bytes across flights. |
| EMS | [RFC 9846 Appendix D](https://www.rfc-editor.org/rfc/rfc9846.html#appendix-D), retaining the formulas of historical RFC 7627 §§3–5.2. Type 23 has an empty payload. The session hash runs through ClientKeyExchange. Offer EMS and acknowledge it when offered. Legacy fallback is configurable. |
| Renegotiation | [RFC 5746 §§3.2–3.6](https://www.rfc-editor.org/rfc/rfc5746.html#section-3.2) and [RFC 9325 §3.5](https://www.rfc-editor.org/rfc/rfc9325.html#section-3.5). Send empty `renegotiation_info` (data `00`). Respond to that extension or SCSV `0x00FF`. The client requires acknowledgment. Reject post-handshake handshakes with fatal `unexpected_message` (10). |
| Framing | Bound each complete handshake message to 16 KiB. Check vector boundaries, full elements, extension uniqueness and payload lengths. Ignore unrecognized client extensions and reject unsolicited server extensions. Validate [RFC 7685 §3](https://www.rfc-editor.org/rfc/rfc7685.html#section-3) padding. Reject empty handshake fragments and out-of-order messages. |

## Cipher suites and secrets

[RFC 5487 §§2 and 3.1](https://www.rfc-editor.org/rfc/rfc5487.html#section-3.1) assigns all five code points. [RFC 4785 §§3–5](https://www.rfc-editor.org/rfc/rfc4785.html#section-3) describes the earlier SHA-1 NULL suites. None of those code points is enabled. [RFC 10015 §§3–4](https://www.rfc-editor.org/rfc/rfc10015.html#section-3) excludes the finite-field DHE and RSA variants. Only plain PSK is selectable.

| IDs | PRF and transcript hash | Record construction |
| --- | --- | --- |
| `00A8`, `00A9` | SHA-256, SHA-384 respectively | AES-128-GCM or AES-256-GCM, 16-byte tag |
| `00AE`, `00AF` | SHA-256, SHA-384 respectively | AES-128-CBC or AES-256-CBC, fresh explicit IV, full HMAC |
| `00B0` | SHA-256 | Cleartext plus HMAC-SHA-256, diagnostic use only |

The [IANA cipher registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml) marks the four encrypted suites N and NULL D. [RFC 9847 §§3, 5](https://www.rfc-editor.org/rfc/rfc9847.html#section-5) explains these designations. Enabling NULL for a test explicitly departs from [RFC 9325 §4.1](https://www.rfc-editor.org/rfc/rfc9325.html#section-4.1). That setting provides no privacy.

[RFC 4279 §2](https://www.rfc-editor.org/rfc/rfc4279.html#section-2) encodes the preliminary secret as two uint16-length-prefixed vectors of equal size, first zeroes and then the PSK. [RFC 2104 §2](https://www.rfc-editor.org/rfc/rfc2104.html#section-2) reduces an overlong HMAC key by hashing it. The implementation evaluates every possible long preliminary-secret length and selects the corresponding block with `crypto/subtle`. This equalizes hash work for supported PSK sizes.

The TLS 1.2 PRF, main-secret derivation and key expansion follow the historical formulas in RFC 5246 §§5, 6.3 and 8.1 under RFC 9846 Appendix D. The 48-byte main secret uses either the session hash and `extended master secret`, or client then server random and `master secret`. Key expansion reverses the randoms and partitions the result into directional MAC keys, cipher keys and GCM salts. The 12-byte client verify value covers the handshake through ClientKeyExchange. The server value also covers the client Finished.

The server computes both candidate schedules before sending any protected record. Each protected client fragment is read once and authenticated independently for both slots. Before reading a protected Finished body, both peers check its wire length against the 16-byte message plus suite overhead, including up to 256 bytes of CBC padding. The negotiated expansion limit also applies. Both slots reach the fixed-size Finished comparison after authentication attempts, including on authentication failure. A random dummy fills every unused slot and cannot be selected. If both keys work, index 0 wins. Per-identity policy is enforced before completing the server flight. Missing identities and failed authentication yield `decrypt_error` (51) by default as allowed by RFC 4279 §2. Alert 115 is an explicit diagnostic option. Lookup latency, scheduling and the host's cryptographic implementation remain outside the package's timing controls.

Temporary PSK copies, preliminary secrets, PRF buffers, main secrets and key blocks are cleared after use. Closing clears owned MAC keys and drops cipher references. Go does not expose a way to erase all internal cipher schedules, compiler copies or process memory. The application owns the original keys.

## Records and extensions

The TLS 1.2 record layout follows historical RFC 5246 §§6.1–6.2.3.3. The [IANA extension registry](https://www.iana.org/assignments/tls-extensiontype-values/tls-extensiontype-values.xhtml) lists the extension codes.

- **Empty fragments** follow historical RFC 5246 §6.2.1. Readers skip up to 16 consecutive authenticated empty application records. The 17th triggers `unexpected_message` to bound work without progress. A read timeout preserves the count. Empty handshake, alert and ChangeCipherSpec fragments are invalid.
- **Closure** differs from the immediate reply required by historical RFC 5246 §7.2.1. On receiving `close_notify`, `Read` returns `io.EOF` without sending a reply. Call `Close` promptly to attempt a reply and release resources. `CloseWrite` sends the alert explicitly and leaves reads available. The relaxed closure rule in RFC 9846 §6.1 applies to TLS 1.3.
- **GCM** follows [RFC 5288 §§3 and 6.1](https://www.rfc-editor.org/rfc/rfc5288.html#section-3) and [verified EID 4694](https://errata.rfc-editor.org/eid4694/). Each local writer concatenates a four-byte salt and its eight-byte sequence number. Readers use the peer's explicit nonce. Each direction has independent keys and starts at sequence zero for Finished. The writer allows 2²⁴ records per key, including Finished, plus one final `close_notify`. This stays below the sender limit recommended by [RFC 9325 §4.4](https://www.rfc-editor.org/rfc/rfc9325.html#section-4.4). Reconnect before reaching the write limit. Readers accept authenticated records past this local threshold. Neither direction may wrap its 64-bit sequence number (historical RFC 5246 §6.1).
- **EtM** uses [RFC 7366 §§2–3](https://www.rfc-editor.org/rfc/rfc7366.html#section-3) and [verified EID 4212](https://errata.rfc-editor.org/eid4212/). Extension 22 is empty and applies only to CBC. Authenticate the explicit IV and ciphertext, excluding the external MAC from the authenticated length. Verify before decrypting.
- **Legacy CBC** is a compatibility exception to the preference in [RFC 9325 §4.2](https://www.rfc-editor.org/rfc/rfc9325.html#section-4.2). For each possible padding size from one through 256 bytes that fits in the public record length, verify the padding suffix and compute a full HMAC at the corresponding offset. Select a length only on a combined match. Padding and MAC failures produce `bad_record_mac` (20) after authentication is established. The tests count hash operations and cover every padding size. These checks do not prove constant elapsed time on every CPU. See the [Go AES implementation notes](https://pkg.go.dev/crypto/aes).
- **MFL** follows [RFC 6066 §4](https://www.rfc-editor.org/rfc/rfc6066.html#section-4). Type 1 maps codes 1–4 to 512, 1024, 2048 and 4096 plaintext bytes. Echo a valid request and apply it immediately to both directions, including handshake records. Invalid codes and mismatched echoes trigger `illegal_parameter` (47).
- **RSL** follows [RFC 8449 §§4–5](https://www.rfc-editor.org/rfc/rfc8449.html#section-4). Type 28 sets the sender's receive limit on protected plaintext. Clients advertise 16384 by default and omit RSL when configured for MFL alone. The server ignores MFL when both are offered. The client rejects a dual response. Values below 64 are illegal. Cap a future client's larger limit at 16384. Enforce §4.1's additional CBC expansion bound for a reduced RSL. Oversize records yield `record_overflow` (22).

## Standards review

Checked 2026-12-19 against RFC Editor publication metadata, full errata records and the IETF Datatracker's document and filtered update/obsolescence relations. The relationship checks agreed for the profile documents. [RFC 4279](https://datatracker.ietf.org/doc/rfc4279/) and [RFC 4785](https://datatracker.ietf.org/doc/rfc4785/) have updates from RFCs 8996 and 10015. RFC 10015 also updates [RFC 5487](https://datatracker.ietf.org/doc/rfc5487/) and [RFC 5288](https://datatracker.ietf.org/doc/rfc5288/). RFC 9325 updates RFCs 5288 and 6066. RFCs 8449 and 9846 also amend RFC 6066.

| Errata records | Disposition |
| --- | --- |
| [RFC 9846](https://errata.rfc-editor.org/search/?rfc_number=9846&presentation=records) | Applied verified 9040. Reported 9042, 9043, 9157, 9161 and 9404 remain unverified. |
| [RFC 6066](https://errata.rfc-editor.org/search/?rfc_number=6066&presentation=records) | Verified 3283 concerns server names and 4817 concerns OCSP. Neither changes MFL. Reported 5658 concerns SNI. |
| [Historical RFC 5246](https://errata.rfc-editor.org/search/?rfc_number=5246&presentation=records) | Applied relevant verified corrections 3122, 4507 and 4750. Verified 1585, 2643, 2864, 2865, 3123, 4109 and 4912 concern excluded certificate, SSLv2, signature or asymmetric exchange syntax. Held 2165, 2390, 4007, 4885 and 6244. Rejected 3191, 4382, 5036, 5352, 5409, 5535 and 6572. |
| [RFC 8996](https://errata.rfc-editor.org/search/?rfc_number=8996&presentation=records) | Verified 7103 and 7796 correct references. Held 7769. |
| [RFC 2104](https://errata.rfc-editor.org/search/?rfc_number=2104&presentation=records) | Verified 501 concerns example code. Held 2794, 3694 and 4809. Rejected 4459, 8185 and 8296. |

Held, rejected and unverified entries did not change behavior. Other reviewed updates concerning certificates, SSL, RC4, finite-field groups, non-PSK suites and registry administration introduce no additional supported modes.

The [TLS working group](https://datatracker.ietf.org/wg/tls/documents/) and [UTA working group](https://datatracker.ietf.org/wg/uta/documents/) also list work in progress. The [individual TLS 1.2 deprecation proposal](https://datatracker.ietf.org/doc/draft-usama-tls-1-2-deprecated/) is a draft. [Large record sizes](https://datatracker.ietf.org/doc/draft-ietf-tls-super-jumbo-record-limit/) and [IoT profiles](https://datatracker.ietf.org/doc/draft-ietf-uta-tls13-iot-profile/) target TLS or DTLS 1.3. No draft changes the implemented wire format.
