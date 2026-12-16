"use strict";

// The static client deliberately fails closed until a real signalling endpoint
// and the reviewed pairing protocol are deployed. Never fabricate a pairing code.
const status = document.querySelector("#service-status");
const start = document.querySelector("#start");
const signallingUrl = ""; // Set by a controlled release build after deployment.
if (signallingUrl) {
  status.textContent = "Pairing service configured; session flow is not yet enabled.";
} else {
  status.textContent = "Pairing service is not configured";
}
start.disabled = true;
