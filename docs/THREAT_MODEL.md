# Threat model

## Assets
- Recipient screen contents and personal data.
- Control of recipient keyboard and pointer.
- Session credentials, ephemeral private keys and signalling metadata.
- Operator identity and session audit records.

## Trust boundaries
- Recipient browser and OS permission UI.
- Operator native application and operator OS account.
- HTTPS signalling service and its database.
- STUN/TURN infrastructure and untrusted networks.
- Static site hosting and its build/deployment pipeline.

## Threats and required mitigations

| Threat | Required mitigation |
|---|---|
| Guessing or brute-forcing a pairing code | At least 40 bits of code entropy where practical, very short TTL, one-time use, server-side attempt limits, per-source throttling, abuse monitoring. |
| Code interception / wrong-party pairing | Out-of-band confirmation of a session fingerprint by both parties; code alone grants no access. |
| Malicious or compromised signalling | End-to-end peer key confirmation; signed session messages; never trust signalling claims about peer identity. |
| Replay | Nonces, session IDs, expiry, monotonic sequence numbers and one-time redemption. |
| Cross-site request forgery / origin abuse | Strict Origin allow-list, CSRF protection where cookies are used, restrictive CORS, CSP and no wildcard credentials. |
| XSS on static client | Strict CSP, no inline scripts, dependency minimisation, pinned builds, code review and reproducible releases. |
| Unauthorised capture/control | Browser permission for capture; separate recipient consent for every control session; persistent indicator and immediate revoke. |
| TURN operator observing traffic | WebRTC DTLS-SRTP/DTLS; no plaintext media/data at relay; short-lived TURN credentials. |
| Denial of service | Rate limits, quotas, bounded message sizes, connection limits and timeouts. |
| Malicious operator | Recipient-visible identity/fingerprint, explicit consent, no hidden access, session termination and privacy-preserving audit. |

## Pairing protocol requirements

1. Recipient requests a session. Server creates a random session ID, a short human-readable code and a separate high-entropy secret.
2. The code is a rendezvous handle only. The secret is delivered only through the authenticated session bootstrap and is never logged or stored in plaintext.
3. Operator submits the code; the server applies throttles and returns a challenge, not access.
4. The operator establishes a WebRTC offer before screen capture is requested. Both sides display the SHA-256 DTLS certificate fingerprint from the same SDP offer; the recipient compares the full fingerprint verbally with the operator over an independent channel.
5. Recipient explicitly accepts screen sharing only after the fingerprint matches, then chooses a display in the browser permission picker. A separate consent action is required before any future control capability.
6. Code redemption is atomic and single-use. Session credentials expire and are invalidated on disconnect/stop.
7. All state transitions are enforced server-side. Clients cannot promote themselves by sending a guessed state.

## Pairing code design

Use a CSPRNG, not timestamps, counters, UUID fragments or Math.random. A 6-digit decimal code has only about 20 bits and is not sufficient as a bearer credential. If a six-digit UX is retained, compensate with a very short TTL, strict server-side throttling, one active challenge per recipient, one-time redemption, and a separate high-entropy cryptographic secret. Prefer a larger human-friendly alphabet/code length to improve online guessing resistance.

## Non-goals
No stealth, unattended access, persistence, bypassing OS prompts, credential extraction, or remote execution. This product is for visible, consent-based support only.

## Release gate
Do not label any build secure or production-ready until the protocol, implementation, dependency tree, server configuration and platform-specific input backend have undergone independent security review and penetration testing.
