import { validatePairingCode } from "./wasm-core.js";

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
const sharingPanel = document.querySelector("#sharing-panel");
const preview = document.querySelector("#local-preview");
const stopButton = document.querySelector("#stop");

let socket = null;
let peer = null;
let stream = null;
let sessionId = null;
let recipientToken = null;
let expiryTimer = null;
let remoteDescriptionSet = false;
const pendingIce = [];

function status(message) {
  statusNode.textContent = message;
}

function send(kind, payload = {}) {
  if (socket && socket.readyState === WebSocket.OPEN) {
    socket.send(JSON.stringify({ kind, payload }));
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
    if (!response.ok) throw new Error(response.status === 429 ? "Too many requests. Please wait before trying again." : "Unable to create a session.");
    const data = await response.json();
    if (!(await validatePairingCode(data.code))) {
      throw new Error("The pairing service returned an invalid code.");
    }
    sessionId = data.session_id;
    recipientToken = data.recipient_token;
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
        stopLocalMedia();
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
    send("stop");
    status("Pairing code expired.");
    stopSession(false);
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
    if (expiryTimer) window.clearInterval(expiryTimer);
    expiryTimer = null;
    expiryNode.textContent = "Pairing code redeemed. Review the request below.";
    consentPanel.hidden = false;
    status("Your IT professional has joined. Review the request before sharing.");
    return;
  }
  if (message.kind === "offer") {
    if (!stream || !peer) return;
    await peer.setRemoteDescription(message.payload);
    remoteDescriptionSet = true;
    for (const candidate of pendingIce.splice(0)) await peer.addIceCandidate(candidate);
    const answer = await peer.createAnswer();
    await peer.setLocalDescription(answer);
    send("answer", peer.localDescription.toJSON());
    return;
  }
  if (message.kind === "ice" && peer) {
    if (remoteDescriptionSet) await peer.addIceCandidate(message.payload);
    else pendingIce.push(message.payload);
    return;
  }
  if (message.kind === "stop") {
    stopSession(true);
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
    peer = new RTCPeerConnection({
      iceServers: [{ urls: "stun:stun.l.google.com:19302" }]
    });
    for (const track of stream.getTracks()) peer.addTrack(track, stream);
    peer.onicecandidate = event => {
      if (event.candidate) send("ice", event.candidate.toJSON());
    };
    peer.onconnectionstatechange = () => {
      if (peer && ["failed", "disconnected"].includes(peer.connectionState)) {
        status("Media connection interrupted.");
      }
    };
    stream.getVideoTracks()[0].addEventListener("ended", () => {
      send("stop");
      stopSession(true);
      status("Screen sharing stopped.");
    });
    consentPanel.hidden = true;
    sharingPanel.hidden = false;
    status("Your screen is being shared. You can stop at any time.");
    send("consent", { approved: true });
  } catch (error) {
    status(error.name === "NotAllowedError"
      ? "Screen sharing was cancelled. No screen was shared."
      : "Unable to start screen sharing.");
    approveButton.disabled = false;
    send("consent", { approved: false });
  }
}

function stopLocalMedia() {
  if (peer) peer.close();
  peer = null;
  if (stream) stream.getTracks().forEach(track => track.stop());
  stream = null;
  preview.srcObject = null;
  remoteDescriptionSet = false;
  pendingIce.length = 0;
  sharingPanel.hidden = true;
}

function stopSession(closeSocket = true) {
  if (expiryTimer) window.clearInterval(expiryTimer);
  expiryTimer = null;
  stopLocalMedia();
  consentPanel.hidden = true;
  if (closeSocket && socket && socket.readyState === WebSocket.OPEN) {
    send("stop");
    socket.close();
  }
  socket = null;
  sessionId = null;
  recipientToken = null;
  startButton.hidden = false;
  startButton.disabled = false;
  sessionPanel.hidden = true;
}

startButton.addEventListener("click", startSession);
approveButton.addEventListener("click", approveScreenShare);
stopButton.addEventListener("click", () => {
  send("stop");
  stopSession(true);
  status("Session ended. Your screen is no longer shared.");
});

if (!base) {
  status("Pairing service is not configured");
  startButton.disabled = false;
}
