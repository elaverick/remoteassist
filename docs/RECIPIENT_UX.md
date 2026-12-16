# Recipient session indicator and consent UX

## Purpose

The person receiving help must always be able to tell when their desktop is visible to another person, whether that person can control it, and how to end access immediately. The indicator is part of the security boundary, not optional decoration.

## Persistent sharing indicator

When screen capture is active, show a compact, always-on-top floating bar near the top centre of the primary display. It should feel like a restrained combination of the Microsoft Teams sharing bar and the iPhone Dynamic Island: recognisable at a glance, compact when idle, expandable when the recipient wants detail.

The indicator must:
- Remain visible above ordinary application windows for the entire period that capture is active.
- Not be dismissible, hidden behind the main window, or removed by minimising/closing the main RemoteAssist window.
- Show an unmistakable live-sharing icon and the words **Your screen is being shared**.
- Show the current permission state separately: **Viewing only** or **Remote control enabled**.
- Offer a prominent **Stop sharing** action, reachable in one click.
- Expand to show the connected support identity/fingerprint, session duration and separate controls for revoking remote control.
- Return to a compact pill when collapsed, without hiding the sharing text or stop action.
- Use high-contrast colours and a non-colour-only status distinction. Avoid flashing or animation that could be mistaken for an OS alert.

The bar is positioned within the work area, not over the taskbar or system critical UI. It should support multiple displays and follow the display containing the captured desktop. If the indicator cannot be kept visible, capture and remote input must stop rather than continue invisibly.

## Consent flow

1. The recipient starts the portable executable. It creates a short-lived pairing session and displays the code and expiry.
2. When an operator joins, the recipient sees a consent window identifying the incoming support session.
3. The recipient approves screen viewing explicitly. No capture begins before approval.
4. Remote control is a separate permission request, with a clear explanation and a separate approval action.
5. The always-on-top indicator appears before the first captured frame is sent.
6. The recipient can revoke control while keeping screen viewing active.
7. **Stop sharing** ends the entire session locally. It stops capture, releases all injected keys/buttons, closes the peer connection, invalidates local session credentials and prevents that session from being reactivated.
8. Operator disconnect, network loss, capture failure or indicator failure also ends the session safely. Reconnection requires a new pairing and fresh consent.

## Interaction details

- The stop action must be handled locally and synchronously: the UI first closes the local permission gate, then shuts down capture/input and tears down transport.
- The remote peer cannot veto, delay or reverse a recipient stop/revoke action.
- When control is enabled, the indicator must make this more prominent than view-only status.
- Keyboard focus, accessibility names, high contrast and screen-reader announcements are required.
- Do not use a tray icon, taskbar icon, toast or title-bar text as the sole indication.
- Never allow the indicator to be covered by a full-screen application. If Windows cannot guarantee this for a particular display mode, stop sharing or provide an OS-level fallback that remains visible.
- The indicator itself must not expose a "hide forever" or "don't show again" option.

## State mapping

| Session state | Recipient-visible state | Capture | Remote input |
|---|---|---:|---:|
| Waiting for operator | Pairing code and expiry | Off | Off |
| Waiting for recipient consent | Incoming support request | Off | Off |
| Active view only | Your screen is being shared · Viewing only | On | Off |
| Active control | Your screen is being shared · Remote control enabled | On | On |
| Ended | Session ended / disconnected | Off | Off |

\n## Implementation constraints

The native Windows recipient app owns this UI and the session state. Do not implement it as a browser extension or depend on a browser tab remaining open. The indicator must be driven by the same local state machine that gates capture and input. UI state alone is never authorization: every input event must also be rejected by the recipient-side control gate unless the session is in the active-control state.

Windows 10/11 x64 is the first target. Do not elevate, install a service, add persistence or bypass secure desktop/UAC boundaries.