# RemoteAssist

A native, consent-driven remote assistance tool for helping people with their home PCs. The recipient and IT professional each run a lightweight Windows application. A Rust signalling service coordinates pairing; WebRTC carries encrypted screen and input traffic.

> **Status: working prototype under active development. Not production-ready.** The repository currently contains the Rust signalling service, one-time pairing, a browser screen-sharing prototype, TURN support and an early operator desktop shell. Native recipient screen capture and remote input are the next major implementation milestone. Do not use it to access real machines or transmit sensitive information.

## Product direction

RemoteAssist is moving to a **native executable on both ends**:

1. The recipient downloads and runs RemoteAssist. No browser extension, browser permission workflow, permanently installed service or administrator rights should be required for ordinary interactive desktop support.
2. The recipient is shown an eight-character uppercase Crockford Base32 pairing code (XXXX-XXXX) with a two-minute redemption window.
3. The IT professional runs the operator application and enters the code.
4. The recipient explicitly approves the support session and interactive control. The session has a persistent visible indicator and an immediate stop button.
5. Both applications close the session and discard ephemeral credentials when support ends.

The first supported recipient platform is Windows 10/11 x64. Keep the protocol and core session logic portable so Linux and macOS can follow, but do not delay the Windows product for cross-platform abstractions.

## Architecture

| Component | Technology | Responsibility |
|---|---|---|
| Recipient application | Rust native Windows executable | Pairing, consent, screen capture, input injection, session indicator and stop control |
| Operator application | Rust native desktop application | Pairing, remote display, keyboard/mouse controls and session management |
| Shared protocol | Rust crate | Authenticated messages, input events, session state and versioning |
| Signalling service | Rust | Pairing lifecycle, authenticated signalling, rate limits and ICE configuration |
| Media/data transport | WebRTC | Encrypted screen media and reliable/unreliable control data channels |
| TURN | coturn | Connectivity fallback for restrictive home routers and carrier-grade NAT |

The existing static browser recipient page and browser operator UI are prototypes and useful test tools, not the intended end-user experience. Keep them available during development until the native applications have equivalent functionality; then retire or demote them to diagnostics.

GitHub Pages can continue to host documentation and prototype builds, but it does not run signalling or TURN. Those services require separate hosting. Neither home PC should need inbound router ports opened: both clients establish outbound connections, using TURN when direct connectivity fails.

## Recipient safety indicator

The recipient app must show a persistent, always-on-top sharing bar while capture is active. It clearly distinguishes viewing-only from remote-control access, offers a one-click local stop action, and allows control to be revoked without ending viewing. The indicator cannot be dismissed or hidden while sharing; if it cannot remain visible, the session must stop. See [docs/RECIPIENT_UX.md](docs/RECIPIENT_UX.md) for the consent flow, state mapping and interaction requirements.

## Remote-control design

- Use Windows Graphics Capture (or an appropriate Windows capture API) for desktop capture.
- Use SendInput for ordinary mouse and keyboard injection.
- Run as the logged-in user, without elevation, service installation or persistence.
- Do not attempt to bypass Windows secure desktop, UAC consent screens, lock screens or other protected input boundaries.
- Make screen viewing and interactive control separately consented capabilities.
- Validate every control message, bound rates and payload sizes, and reject input until the recipient has explicitly enabled control.
- Keep a prominent always-visible session indicator and immediate stop action.
- No unattended access, stealth, hidden persistence, credential collection or automatic reconnection.

## Security principles

- A pairing code is a locator, **not an authentication factor**. It is backed by separate high-entropy session credentials, single-use redemption and server-side rate limits.
- Bind a session to both participants' ephemeral public keys. Show a short authentication fingerprint to both ends and require independent confirmation before enabling control.
- WebRTC DTLS-SRTP protects media and DTLS protects data channels. Signalling requires HTTPS/WSS and authenticated messages; encryption alone does not authenticate the intended human.
- Generate codes with a cryptographically secure RNG; store only a keyed hash server-side; enforce single-use redemption, expiry, per-IP and per-session throttles, and generic error responses.
- No capture or input before explicit recipient consent.
- Dependencies must be pinned/reviewed; releases should be signed; CI should run tests, formatting, linting and dependency/security checks.
- Treat the signalling service and TURN relay as untrusted transport for end-to-end encrypted peer traffic.

## Repository layout

```
web/                  Browser prototype and diagnostics
crates/protocol/      Shared pairing and wire protocol
crates/signalling/    Pairing and signalling service
crates/operator/      IT professional desktop application (currently early shell)
crates/recipient/     Recipient Windows application (next major component)
deploy/               Signalling, Caddy and coturn deployment
docs/                 Architecture, threat model and deployment guidance
.github/workflows/    CI, Pages and release workflows
```

## Development

The Rust rendezvous service, pairing flow, TURN credential issuance and browser screen-sharing prototype are implemented. The native operator shell currently hosts the web operator UI; it is not yet a complete native console. The recipient executable, native desktop capture, input injection and full end-to-end session tests remain outstanding.

The first release target is Windows 10/11 x64. The recipient should be a portable, signed executable that runs without installation or administrator privileges for normal desktop sessions. Do not add a background service or automatic startup.

## Deployment

The signalling service and TURN relay are separate from static hosting. See [deploy/README.md](deploy/README.md) for deployment configuration. The existing GitHub Pages workflow remains useful for the browser prototype while native applications are developed.