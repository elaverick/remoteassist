import { validatePairingCode, transitionSessionState } from "./wasm-core.js";

"use strict";

const config = window.REMOTEASSIST_CONFIG || {};
const base = (config.signallingUrl || "").replace(/\/$/, "");
const startButton = document.querySelector("#start");
const statusNode = document.querySelector("#service-status");
const sessionPanel = document.querySelector("#session");
const codeNode = document.querySelector("#pairing-code");
const expiryNode = document.querySelector("#expiry");
const consentPanel = document.querySelector("#consent-panel");
const approveButton = document.querySelector("#approve");
const rejectButton = document.querySelector("#reject");
const fingerprintNode = document.querySelector("#peer-fingerprint");
const fingerprintConfirm = document.querySelector("#fingerprint-confirm");
const sharingPanel = document.querySelector("#sharing-panel");
const preview = document.querySelector("#local-preview");
const stopButton = document.querySelector("#stop");

let socket = null;
let outgoingSequence = 0;
let peer = null;
let stream = null;
let sessionId = null;
let recipientToken = null;
let iceServers = null;
let expiryTimer = null;
let sessionState = 0;
let remoteDescriptionSet = false;
let localDescriptionReady = false;
const pendingIce = [];
const pendingLocalIce = [];

function status(message) {
  statusNode.textContent = message;
}

function validateIceServers(value) {
  if (!Array.isArray(value) || value.length === 0) {
    throw new Error("The support service did not provide network connectivity settings.");
  }
  return value.map(server => {
    const urls = Array.isArray(server?.urls) ? server.urls : [server?.urls];
    if (urls.length === 0 || urls.some(url => typeof url !== "string" || !/^(stun|stuns|turn|turns):/i.test(url))) {
      throw new Error("The support service returned invalid network connectivity settings.");
    }
    const result = { urls };
    if (server.username !== undefined) {
      if (typeof server.username !== "string" || typeof server.credential !== "string") {
        throw new Error("The support service returned invalid TURN credentials.");
      }
      result.username = server.username;
      result.credential = server.credential;
      if (server.credentialType !== undefined) result.credentialType = server.credentialType;
    }
    return result;
  });
}

async function applySessionEvent(event) {
  const next = await transitionSessionState(sessionState, event);
  if (next === null) {
    status("Invalid session state transition. Ending the session.");
    stopSession(false);
    return false;
  }
  sessionState = next;
  return true;
}

function send(kind, payload = {}) {
  if (socket && socket.readyState === WebSocket.OPEN) {
    socket.send(JSON.stringify({ kind, payload, sequence: ++outgoingSequence }));
  }
}

async function startSession() {
  if (!base || !/^https:\/\//i.test(base)) {
    status("The HTTPS pairing service has not been configured yet.");
    return;
  }
  startButton.disabled = true;
  status("Creating a secure support session…");
  try {
    const response = await fetch(base + "/api/sessions", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}"
    });
    if (!response.ok) throw new Error(response.status === 429 ? "Too many requests. Please wait before trying again." : response.status === 503 ? "The support service is currently at capacity. Please try again shortly." : "Unable to create a session.");
    const data = await response.json();
    if (!(await validatePairingCode(data.code))) {
      throw new Error("The pairing service returned an invalid code.");
    }
    sessionId = data.session_id;
    recipientToken = data.recipient_token;
    iceServers = validateIceServers(data.ice_servers);
    outgoingSequence = 0;
    sessionState = 0;
    codeNode.textContent = data.code;
    sessionPanel.hidden = false;
    startButton.hidden = true;
    status("Waiting for your IT professional to connect…");
    const expiresAt = Date.now() + (data.expires_in_seconds * 1000);
    updateExpiry(expiresAt);
    expiryTimer = window.setInterval(() => updateExpiry(expiresAt), 1000);
    socket = new WebSocket(base.replace(/^https:/i, "wss:") + "/ws/" + encodeURIComponent(sessionId));
    socket.addEventListener("open", () => {
      socket.send(JSON.stringify({ kind: "authenticate", token: recipientToken }));
    });
    socket.addEventListener("message", onMessage);
    socket.addEventListener("close", () => {
      if (sessionId) {
        status("Connection to the support service was lost.");
        void applySessionEvent(sessionState === 0 ? 4 : 5);
        stopSession(false);
      }
    });
    socket.addEventListener("error", () => status("Unable to connect to the support service."));
  } catch (error) {
    status(error.message || "Unable to create a support session.");
    startButton.disabled = false;
  }
}

function updateExpiry(expiresAt) {
  const remaining = Math.max(0, Math.ceil((expiresAt - Date.now()) / 1000));
  expiryNode.textContent = remaining > 0
    ? "Pairing code expires in " + Math.floor(remaining / 60) + ":" + String(remaining % 60).padStart(2, "0")
    : "Pairing code expired. End this session and start again.";
  if (remaining === 0) {
    window.clearInterval(expiryTimer);
    void applySessionEvent(6);
    status("Pairing code expired.");
    stopSession(true);
  }
}

async function onMessage(event) {
  let message;
  try { message = JSON.parse(event.data); } catch { return; }
  if (message.kind === "connected") {
    status("Secure signalling connection established. Waiting for your IT professional…");
    return;
  }
  if (message.kind === "operator_joined") {
    if (!(await applySessionEvent(0))) return;
    if (expiryTimer) window.clearInterval(expiryTimer);
    expiryTimer = null;
    expiryNode.textContent = "Pairing code redeemed. Verify the fingerprint before sharing.";
    status("Your IT professional has joined. Establishing a peer identity check…");
    return;
  }
  if (message.kind === "offer") {
    if (!peer) {
      peer = new RTCPeerConnection({ iceServers });
      peer.onicecandidate = event => {
        if (!event.candidate) return;
        const candidate = event.candidate.toJSON();
        if (localDescriptionReady) send("ice", candidate);
        else pendingLocalIce.push(candidate);
      };
    }
    await peer.setRemoteDescription(message.payload);
    remoteDescriptionSet = true;
    for (const candidate of pendingIce.splice(0)) await peer.addIceCandidate(candidate);
    const fingerprint = extractFingerprint(peer.remoteDescription.sdp);
    if (!fingerprint) {
      status("Unable to verify the support connection. Session aborted.");
      stopSession(true);
      return;
    }
    fingerprintNode.textContent = formatFingerprint(fingerprint);
    fingerprintConfirm.checked = false;
    fingerprintConfirm.disabled = false;
    approveButton.disabled = true;
    consentPanel.hidden = false;
    status("Compare the fingerprint with your IT professional before sharing.");
    return;
  }
  if (message.kind === "ice") {
    if (peer && remoteDescriptionSet) await peer.addIceCandidate(message.payload);
    else pendingIce.push(message.payload);
    return;
  }
  if (message.kind === "stop") {
    await applySessionEvent(4);
    stopSession(false);
    status("Your IT professional ended the session.");
  }
}

async function approveScreenShare() {
  approveButton.disabled = true;
  try {
    // Browser permission UI is mandatory; no capture begins before this click.
    stream = await navigator.mediaDevices.getDisplayMedia({
      video: { frameRate: { ideal: 15, max: 30 } },
      audio: false
    });
    preview.srcObject = stream;
    if (!peer || !remoteDescriptionSet) {
      throw new Error("The support connection has not been verified yet.");
    }
    for (const track of stream.getTracks()) peer.addTrack(track, stream);
    peer.oniceconnectionstatechange = () => {
      if (!peer) return;
      switch (peer.iceConnectionState) {
        case "checking":
          status("Screen sharing is enabled. Finding a direct route or TURN relay…");
          break;
        case "connected":
        case "completed":
          status("Your screen is securely connected to your IT professional.");
          break;
        case "disconnected":
          status("The network connection was interrupted. Trying to recover…");
          break;
        case "failed":
          status("A network path could not be established. The session has ended.");
          stopSession(true);
          break;
      }
    };
    stream.getVideoTracks()[0].addEventListener("ended", () => {
      void applySessionEvent(4);
      stopSession(true);
      status("Screen sharing stopped.");
    });
    const answer = await peer.createAnswer();
    await peer.setLocalDescription(answer);
    if (!(await applySessionEvent(1))) return;
    send("consent", { approved: true });
    send("answer", peer.localDescription.toJSON());
    localDescriptionReady = true;
    for (const candidate of pendingLocalIce.splice(0)) send("ice", candidate);
    consentPanel.hidden = true;
    sharingPanel.hidden = false;
    status("Screen sharing is enabled. Establishing the network connection…");
  } catch (error) {
    if (error.name === "NotAllowedError") {
      if (stream) stream.getTracks().forEach(track => track.stop());
      stream = null;
      preview.srcObject = null;
      status("Screen sharing was cancelled. No screen was shared.");
      approveButton.disabled = false;
      send("consent", { approved: false });
      return;
    }
    status("Unable to start screen sharing. The session has been ended.");
    stopSession(true);
  }
}

function extractFingerprint(sdp) {
  return sdp?.match(/^a=fingerprint:sha-256 ([0-9A-F:]+)$/im)?.[1]?.toUpperCase() || null;
}

function formatFingerprint(value) {
  const compact = value.replaceAll(":", "");
  return compact.match(/.{1,4}/g)?.join(" ") || value;
}

function stopLocalMedia() {
  if (peer) peer.close();
  peer = null;
  if (stream) stream.getTracks().forEach(track => track.stop());
  stream = null;
  preview.srcObject = null;
  remoteDescriptionSet = false;
  localDescriptionReady = false;
  pendingIce.length = 0;
  pendingLocalIce.length = 0;
  sharingPanel.hidden = true;
}

function stopSession(notifyPeer = true) {
  if (expiryTimer) window.clearInterval(expiryTimer);
  expiryTimer = null;
  stopLocalMedia();
  consentPanel.hidden = true;
  fingerprintNode.textContent = "";
  fingerprintConfirm.checked = false;
  fingerprintConfirm.disabled = true;
  approveButton.disabled = true;
  if (socket && socket.readyState === WebSocket.OPEN) {
    if (notifyPeer) send("stop");
    socket.close();
  }
  socket = null;
  sessionId = null;
  recipientToken = null;
  iceServers = null;
  startButton.hidden = false;
  startButton.disabled = false;
  sessionPanel.hidden = true;
}

startButton.addEventListener("click", startSession);
fingerprintConfirm.addEventListener("change", () => {
  approveButton.disabled = !fingerprintConfirm.checked;
});
approveButton.addEventListener("click", approveScreenShare);
rejectButton.addEventListener("click", () => {
  void applySessionEvent(4);
  stopSession(true);
  status("Support request rejected. No screen was shared.");
});
stopButton.addEventListener("click", () => {
  void applySessionEvent(4);
  stopSession(true);
  status("Session ended. Your screen is no longer shared.");
});

if (window.top !== window.self) {
  startButton.disabled = true;
  status("For your protection, RemoteAssist must be opened in its own browser tab.");
} else if (!base) {
  status("Pairing service is not configured");
  startButton.disabled = false;
}
