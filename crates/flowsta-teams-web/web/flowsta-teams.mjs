// Loads the Flowsta team checker (flowsta_teams_web.wasm) and asks it what
// people may do in an app. The module has no imports: it cannot reach the
// network, the disk or the page.

/**
 * @param {BufferSource} bytes The module's bytes.
 * @returns {Promise<{ check: (shown: string, question: object) => any }>}
 */
export async function loadTeamChecker(bytes) {
  const module = await WebAssembly.compile(bytes);
  return {
    /**
     * Asks a shown team a question. Every call runs in a fresh copy of the
     * module, so nothing of one team is left for the next. A call takes as
     * long as the history is large: a server runs it in a worker and stops
     * the worker when it takes too long.
     */
    check(shown, question) {
      const x = new WebAssembly.Instance(module, {}).exports;
      const put = (text) => {
        const bytes = new TextEncoder().encode(text);
        const at = x.flowsta_team_alloc(bytes.length);
        new Uint8Array(x.memory.buffer, at, bytes.length).set(bytes);
        return [at, bytes.length];
      };
      const out = x.flowsta_team_check(
        ...put(shown),
        ...put(JSON.stringify(question)),
      );
      const length = new DataView(x.memory.buffer).getUint32(out, true);
      return JSON.parse(
        new TextDecoder().decode(
          new Uint8Array(x.memory.buffer, out + 4, length),
        ),
      );
    },
  };
}
