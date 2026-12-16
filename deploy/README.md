# Signalling deployment

The static recipient client is published by GitHub Pages. The signalling API must run separately on a public host with a stable DNS name.

## 1. Configure DNS and environment

Create an A/AAAA record for the signalling host, pointing at the machine running Docker Compose. Ensure inbound TCP ports 80 and 443 are reachable (UDP 443 is optional for HTTP/3).

Create a `.env` file in this directory:

```dotenv
RA_DOMAIN=assist.example.com
RA_ALLOWED_ORIGINS=https://elaverick.github.io
```

Use the exact origin serving the recipient/operator pages. For the default GitHub Pages project site, the origin is `https://elaverick.github.io` (not the repository path). If using a custom Pages domain, use that origin instead.

## 2. Start the signalling service

From this directory:

```sh
docker compose -f compose.yml up -d --build
docker compose -f compose.yml logs -f
```

Caddy obtains and renews a TLS certificate automatically. The Rust service listens only on the private Compose network; do not publish port 8080 directly to the internet. The Compose file enables `RA_TRUST_PROXY` because Caddy is the only route to the service. Caddy overwrites `X-Remote-Addr` with the TCP peer address it actually sees, and the Rust service uses only that header for rate limiting. Do not enable this setting if clients can reach the Rust service directly.

The signalling service applies these conservative in-process limits by default: 12 session creations per source IP per minute, 300 globally per minute, 12 pairing-code redemption attempts per source IP per minute, 120 globally per minute, 60 WebSocket handshakes per source IP per minute, and 120 application signalling messages per connection per 10 seconds. The service also caps active sessions at 2,000 and returns HTTP 503 when full. These are starting limits, not a substitute for monitoring or upstream DDoS protection; they apply independently on each service instance.

Check health:

```sh
curl --fail https://assist.example.com/health
```

Expected response: `ok`.

## 3. Configure GitHub Pages

1. In repository Settings → Pages, enable GitHub Actions as the build and deployment source.
2. In Settings → Secrets and variables → Actions → Variables, create `REMOTEASSIST_SIGNAL_URL` with the public HTTPS origin, e.g. `https://assist.example.com`.
3. Run the **Deploy recipient site** workflow (or push a change under `web/`).

The URL is public configuration, not a secret. The workflow writes it into `web/config.js` at build time. If the variable is absent, the site fails closed and does not create sessions.

## Important limitations

- The current operator is a browser-based prototype at `operator.html`; the planned native Rust IT console is not implemented yet.
- This first milestone shares the recipient's screen. It does not inject mouse or keyboard input.
- STUN is currently configured for WebRTC connectivity. A production TURN service and short-lived TURN credentials are required for reliable connectivity across restrictive NATs/firewalls.
- Session state is currently in process memory. Run one signalling instance only; restart loses active sessions. Do not put multiple replicas behind a load balancer yet.
- This is an early prototype, not a security-reviewed production remote-support product.
