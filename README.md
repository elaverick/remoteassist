# RemoteAssist

A browser-first, consent-driven remote assistance tool. The recipient should be able to start a support session from a static HTTPS page; the IT professional uses a native Rust application.

> **Status: working prototype under active development. Not production-ready and not yet capable of remote input control.** The repository now contains a Rust signalling service, one-time pairing, a browser screen-sharing flow, WebAssembly pairing validation, a browser operator prototype, and a Rust desktop WebView shell. The end-to-end deployment still needs configuration and security review. Do not use it to access real machines or transmit sensitive information.

## Goals

- Recipient joins from a browser; no installer for the initial screen-sharing workflow.
- IT professional uses a Rust desktop client.
- Short, human-friendly pairing code with strict expiry, one-time redemption and online rate limiting.
- WebRTC for peer media/data; a signalling service coordinates rendezvous and ICE.
- Explicit, revocable consent; no unattended access.
- Static recipient site deployable to GitHub Pages.

## Important browser boundary

A normal web page can request screen capture using `getDisplayMedia()` after a user gesture and browser permission. It **cannot inject arbitrary operating-system mouse or keyboard input**, enumerate/control arbitrary processes, or bypass OS security boundaries. Therefore:

1. Browser-only recipient mode can share a screen and receive guidance.
2. Full remote mouse/keyboard control requires a recipient-side privileged component (Rust helper, signed browser extension + native messaging host, or an OS-specific remote-control API).
3. The initial design keeps that helper optional and makes the limitation explicit. We must not claim LogMeIn-equivalent control until the helper exists.

## Planned components

| Component | Technology | Responsibility |
|---|---|---|
| Recipient web client | Rust/WASM where useful, TypeScript browser glue | Pairing UI, consent, screen capture, WebRTC |
| IT console | Rust native WebView application | Launches the hosted operator console; remote view currently uses browser WebRTC |
| Signalling service | Rust | Pairing lifecycle, authenticated signalling, rate limits |
| TURN | coturn or managed TURN | Connectivity fallback; relays encrypted WebRTC packets |
| Optional recipient helper | Rust, OS-specific backends | Approved input injection and richer desktop integration |

The static web client can live on GitHub Pages. GitHub Pages cannot run the signalling or TURN service; those require a separately hosted service. The page must fail closed if the configured signalling endpoint is absent.

## Security principles

- A pairing code is a locator, **not an authentication factor**. It is backed by a separate high-entropy session token, single-use redemption and server-side rate limits.
- The current browser flow asks the recipient to compare the operator's DTLS fingerprint over an independent channel before sharing. Mutual peer identity/key confirmation is still required before any remote input capability is introduced.
- Generate codes with a cryptographically secure RNG; store only a keyed hash server-side; enforce single-use redemption, expiry, per-IP and per-session throttles, and generic error responses.
- Bind a session to both participants' ephemeral public keys. Show a short authentication fingerprint to both ends and require confirmation before enabling control.
- WebRTC DTLS-SRTP protects media and DTLS protects data channels. Signalling still needs HTTPS/WSS and authenticated messages; encryption alone does not authenticate the intended human.
- No screen capture before the recipient's explicit browser action. No input control before a separate, explicit consent action.
- Persistent visible session indicator, immediate stop button, inactivity timeout, and audit events that exclude screen contents and secrets.
- No unattended access, stealth, privilege escalation, credential collection, or hidden persistence.
- Dependencies must be pinned/reviewed; releases should be signed; CI should run tests, formatting, linting and dependency/security checks.

## Repository layout (target)

```
web/                 Static recipient site (GitHub Pages)
crates/protocol/     Shared wire types and validation
crates/signalling/   Pairing and signalling service
crates/operator/     Rust IT professional desktop application
crates/recipient/    Optional Rust recipient helper
docs/                Architecture, threat model, deployment
.github/workflows/   CI and Pages deployment
```

## Development

The first browser screen-sharing path and Rust rendezvous service are implemented as a prototype. The recipient client remains static-hostable and uses a small Rust/WebAssembly core for pairing-code validation. The native Rust operator shell is being brought up; it hosts the operator web console and does not yet provide native input injection. Full remote control, peer identity confirmation, TURN, persistent session storage, signed releases and independent security review remain release blockers.

## Operator desktop

The Rust desktop shell embeds the hosted operator console; the recipient does not need an installer for browser screen sharing.

- Build locally with `cargo build --release -p remoteassist-operator`.
- Run with `cargo run -p remoteassist-operator`.
- On Windows, the system WebView2 runtime is required. On Linux, WebKitGTK 4.1 development/runtime libraries are required.
- Set `REMOTEASSIST_OPERATOR_URL` only when testing a trusted alternate HTTPS deployment.
- The `Build operator binaries` workflow produces Windows x64 and Linux x64 artifacts on manual dispatch or a version tag.

The desktop shell currently hosts the web console; it does not yet implement native OS input control.

## Deployment

Enable **GitHub Pages → GitHub Actions** in repository settings. The workflow compiles the WASM protocol core and publishes `web/` on pushes to `main`. Set the repository Actions variable `REMOTEASSIST_SIGNAL_URL` to the public HTTPS origin after deploying the signalling service. See [deploy/README.md](deploy/README.md) for the complete setup.
