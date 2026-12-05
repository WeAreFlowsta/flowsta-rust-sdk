// Loads the Flowsta agreement checker (flowsta_agreements_web.wasm) and
// reads files with it. The module has no imports: it cannot reach the
// network, the page or anything else. Everything happens in this browser.

/**
 * @param {BufferSource | Response | Promise<Response>} source The module's
 *   bytes, or the response of fetching it.
 * @returns {Promise<{ read: (text: string, now?: number) => any }>}
 */
export async function loadChecker(source) {
  const waited = await source;
  const bytes =
    typeof Response !== "undefined" && waited instanceof Response
      ? await waited.arrayBuffer()
      : waited;
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const x = instance.exports;
  return {
    /** Reads an agreement file, a bare document or a proof file. */
    read(text, now = Date.now()) {
      const input = new TextEncoder().encode(text);
      const at = x.flowsta_alloc(input.length);
      new Uint8Array(x.memory.buffer, at, input.length).set(input);
      const out = x.flowsta_read(at, input.length, now);
      const length = new DataView(x.memory.buffer).getUint32(out, true);
      const json = new TextDecoder().decode(
        new Uint8Array(x.memory.buffer, out + 4, length),
      );
      x.flowsta_free(out, length + 4);
      x.flowsta_free(at, input.length);
      return JSON.parse(json);
    },
  };
}

/**
 * Opens what a link holds. A link is `...#<id>.<key>`: the id names the
 * sealed bytes on the server, the key never leaves the browser.
 * @param {string} fragment What follows the `#`.
 * @returns {{ id: string, key: Uint8Array } | null}
 */
export function readLink(fragment) {
  const [id, key64, ...more] = fragment.replace(/^#/, "").split(".");
  if (more.length > 0 || !id || !key64) return null;
  if (!/^[A-Za-z0-9_-]{16,128}$/.test(id) || !/^[A-Za-z0-9_-]{43}$/.test(key64))
    return null;
  const raw = atob(key64.replace(/-/g, "+").replace(/_/g, "/"));
  const key = Uint8Array.from(raw, (c) => c.charCodeAt(0));
  return key.length === 32 ? { id, key } : null;
}

/**
 * Opens the sealed bytes of a link: AES-256-GCM, the 12-byte nonce first.
 * @param {Uint8Array} key
 * @param {Uint8Array} sealed
 * @returns {Promise<string | null>} The file's text, or null if the key does not open it.
 */
export async function openSealed(key, sealed) {
  if (sealed.length < 12 + 16) return null;
  try {
    const aes = await crypto.subtle.importKey("raw", key, "AES-GCM", false, [
      "decrypt",
    ]);
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: sealed.slice(0, 12) },
      aes,
      sealed.slice(12),
    );
    return new TextDecoder("utf-8", { fatal: true }).decode(plain);
  } catch {
    return null;
  }
}
