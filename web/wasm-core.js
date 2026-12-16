const wasmUrl = new URL("./remoteassist_protocol.wasm", import.meta.url);
let wasmInstance;

async function loadWasm() {
  if (!wasmInstance) {
    wasmInstance = (async () => {
      const response = await fetch(wasmUrl, { credentials: "omit", cache: "force-cache" });
      if (!response.ok) throw new Error("RemoteAssist WebAssembly core is unavailable.");
      let result;
      try {
        result = await WebAssembly.instantiateStreaming(response, {});
      } catch {
        const fallback = await fetch(wasmUrl, { credentials: "omit", cache: "force-cache" });
        result = await WebAssembly.instantiate(await fallback.arrayBuffer(), {});
      }
      const exports = result.instance.exports;
      if (!(exports.memory instanceof WebAssembly.Memory)
          || typeof exports.ra_alloc !== "function"
          || typeof exports.ra_dealloc !== "function"
          || typeof exports.ra_validate_pairing_code !== "function"
          || typeof exports.ra_transition_state !== "function"
          || typeof exports.ra_state_permits_control !== "function") {
        throw new Error("RemoteAssist WebAssembly core has an incompatible interface.");
      }
      return exports;
    })();
  }
  return wasmInstance;
}

export async function validatePairingCode(code) {
  const exports = await loadWasm();
  const bytes = new TextEncoder().encode(code);
  const pointer = exports.ra_alloc(bytes.length);
  if (!pointer) throw new Error("Unable to allocate WebAssembly validation buffer.");
  try {
    new Uint8Array(exports.memory.buffer, pointer, bytes.length).set(bytes);
    return exports.ra_validate_pairing_code(pointer, bytes.length) === 1;
  } finally {
    exports.ra_dealloc(pointer, bytes.length);
  }
}

export async function transitionSessionState(state, event) {
  const exports = await loadWasm();
  const next = exports.ra_transition_state(state, event);
  return next === 0xffffffff ? null : next;
}

export async function statePermitsControl(state) {
  const exports = await loadWasm();
  return exports.ra_state_permits_control(state) === 1;
}
