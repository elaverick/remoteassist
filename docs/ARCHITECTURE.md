# Architecture

## First usable milestone

The first milestone is browser screen sharing with a Rust desktop operator shell. It is not full remote desktop control. The recipient opens the static page and starts a support session. The operator redeems the one-time pairing code, establishes a WebRTC offer, and reads the DTLS certificate fingerprint to the recipient. The recipient compares the fingerprint over an independent channel, then explicitly chooses a screen/window in the browser picker.

## Components

### Static recipient client
- Served over HTTPS from GitHub Pages.
- Small static shell; browser APIs own display capture and WebRTC.
- Rust/WASM is appropriate for shared protocol parsing/validation if it adds value, but it cannot replace browser APIs.
- Never embed server secrets in static assets.
- Strict CSP, no third-party analytics, no remote scripts.

### Signalling service
- Rust async service (Tokio + Axum or equivalent).
- WebSocket signalling over TLS.
- Atomic pairing redemption, expiry, rate limits, origin allow-list and bounded messages.
- Does not receive screen media; it relays only session negotiation messages.
- A TURN service is separate. GitHub Pages is static hosting only.

### Operator application
- Rust desktop app.
- Authenticated operator identity and session UI.
- WebRTC peer connection and screen rendering.
- Native packaging and code signing for supported platforms.

### Optional recipient helper
- Rust service launched only by the recipient, with explicit OS consent.
- Exposes a narrow, authenticated local IPC interface to the browser.
- Input injection is platform-specific and must be guarded by a per-session allow/deny gate.
- Never install as a background service in the initial product.

## Transport

- HTTPS/WSS for signalling.
- WebRTC for media and data. Standard WebRTC DTLS-SRTP and DTLS-protected data channels are mandatory.
- ICE with STUN and TURN fallback.
- Do not implement custom cryptography. Use audited protocol libraries.
- For protection against a malicious signalling service, add end-to-end peer authentication/key confirmation; WebRTC transport encryption alone does not prove the peer is the intended support engineer.

## Hosting

GitHub Pages serves `web/` through a GitHub Actions workflow. The signalling API and TURN relay need independent hosting. A static-only deployment may show the landing page and explain that pairing is unavailable; it must never generate a pretend pairing code or imply a session exists.
