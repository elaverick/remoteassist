import { validatePairingCode } from "./wasm-core.js";

"use strict";

const config = window.REMOTEASSIST_CONFIG || {};
const base = (config.signallingUrl || "").replace(/\/$/, "");
const form = document.querySelector("#join-form");
const codeInput = document.querySelector("#pairing-code");
const joinButton = document.querySelector("#join");
const statusNode = document.querySelector("#operator-status");
const viewer = document.querySelector("#viewer");
const video = document.querySelector("#remote-screen");
const disconnectButton = document.querySelector("#disconnect");
const fingerprintPanel = document.querySelector("#fingerprint-panel");
const fingerprintNode = document.querySelector("#operator-fingerprint");

let socket = null;
let outgoingSequence = 0;
let peer = null;
let sessionId = null;
let operatorToken = null;
let iceServers = null;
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

function send(kind, payload = {}) {
  if (socket && socket.readyState === WebSocket.OPEN) {
    socket.send(JSON.stringify({ kind, payload, sequence: ++outgoingSequence }));
  }
}

async function join(event) {
  event.preventDefault();
  if (!base || !/^https:\/\//i.test(base)) {
    status("The HTTPS pairing service has not been configured.");
    return;
  }
  joinButton.disabled = true;
  status("Checking pairing code…");
  try {
    const code = codeInput.value.trim();
    if (!(await validatePairingCode(code))) {
      throw new Error("Enter an eight-character uppercase Crockford code in XXXX-XXXX format.");
    }
    status("Requesting session…");
    const response = await fetch(base + "/api/sessions/join", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code })
    });
    if (!response.ok) throw new Error(response.status === 429 ? "Too many attempts. Try again later." : response.status === 503 ? "The support service is currently at capacity. Please try again shortly." : "Session unavailable. Check the code and expiry.");
    const data = await response.json();
    sessionId = data.session_id;
    operatorToken = data.operator_token;
    iceServers = validateIceServers(data.ice_servers);
    outgoingSequence = 0;
    socket = new WebSocket(base.replace(/^https:/i, "wss:") + "/ws/" + encodeURIComponent(sessionId));
    socket.addEventListener("open", () => {
      socket.send(JSON.stringify({ kind: "authenticate", token: operatorToken }));
      status("Waiting for the recipient to approve screen sharing…");
    });
    socket.addEventListener("message", onMessage);
    socket.addEventListener("close", cleanup);
    socket.addEventListener("error", () => status("Connection error."));
  } catch (error) {
    status(error.message || "Unable to connect.");
    joinButton.disabled = false;
  }
}

async function onMessage(event) {
  let message;
  try { message = JSON.parse(event.data); } catch { return; }
  if (message.kind === "connected") {
    status("Connected. Establishing a peer fingerprint for verbal verification…");
    await startPeer();
    return;
  }
  if (message.kind === "consent" && message.payload?.approved === true) {
    status("Recipient approved screen sharing. Waiting for media…");
    return;
  }
  if (message.kind === "consent" && message.payload?.approved === false) {
    status("The recipient cancelled the browser screen picker. They may retry or end the session.");
    return;
  }
  if (message.kind === "answer") {
    await peer?.setRemoteDescription(message.payload);
    remoteDescriptionSet = true;
    for (const candidate of pendingIce.splice(0)) await peer.addIceCandidate(candidate);
    status("Screen sharing connected.");
    return;
  }
  if (message.kind === "ice" && peer) {
    if (remoteDescriptionSet) await peer.addIceCandidate(message.payload);
    else pendingIce.push(message.payload);
    return;
  }
  if (message.kind === "stop") cleanup();
}

async function startPeer() {
  if (peer) return;
  peer = new RTCPeerConnection({ iceServers });
  peer.addTransceiver("video", { direction: "recvonly" });
  peer.ontrack = event => {
    video.srcObject = event.streams[0];
    viewer.hidden = false;
  };
  peer.onicecandidate = event => {
    if (!event.candidate) return;
    const candidate = event.candidate.toJSON();
    if (localDescriptionReady) send("ice", candidate);
    else pendingLocalIce.push(candidate);
  };
  peer.oniceconnectionstatechange = () => {
    if (!peer) return;
    switch (peer.iceConnectionState) {
      case "checking":
        status("Finding a direct route or TURN relay…");
        break;
      case "connected":
      case "completed":
        status("Secure media path established. Screen sharing connected.");
        break;
      case "disconnected":
        status("The media path was interrupted. Trying to recover…");
        break;
      case "failed":
        status("A network path could not be established. Ending the session.");
        send("stop");
        cleanup();
        break;
    }
  };
  const offer = await peer.createOffer();
  await peer.setLocalDescription(offer);
  send("offer", peer.localDescription.toJSON());
  localDescriptionReady = true;
  for (const candidate of pendingLocalIce.splice(0)) send("ice", candidate);
  const fingerprint = extractFingerprint(peer.localDescription.sdp);
  if (!fingerprint) {
    status("Unable to establish a peer certificate fingerprint. Session aborted.");
    cleanup();
    return;
  }
  fingerprintNode.textContent = formatFingerprint(fingerprint);
  fingerprintPanel.hidden = false;
  status("Read the fingerprint to the recipient. Wait for them to confirm an exact match.");
}

function extractFingerprint(sdp) {
  return sdp?.match(/^a=fingerprint:sha-256 ([0-9A-F:]+)$/im)?.[1]?.toUpperCase() || null;
}

function formatFingerprint(value) {
  const compact = value.replaceAll(":", "");
  return compact.match(/.{1,4}/g)?.join(" ") || value;
}

function cleanup() {
  if (peer) peer.close();
  peer = null;
  if (socket && socket.readyState === WebSocket.OPEN) socket.close();
  socket = null;
  video.srcObject = null;
  viewer.hidden = true;
  fingerprintPanel.hidden = true;
  fingerprintNode.textContent = "";
  sessionId = null;
  operatorToken = null;
  iceServers = null;
  remoteDescriptionSet = false;
  localDescriptionReady = false;
  pendingIce.length = 0;
  pendingLocalIce.length = 0;
  joinButton.disabled = false;
  status("Session ended.");
}

form.addEventListener("submit", join);
disconnectButton.addEventListener("click", () => {
  send("stop");
  cleanup();
});
if (window.top !== window.self) {
  joinButton.disabled = true;
  status("For your protection, open the RemoteAssist operator console in its own browser tab.");
} else if (!base) {
  status("Pairing service is not configured.");
}
