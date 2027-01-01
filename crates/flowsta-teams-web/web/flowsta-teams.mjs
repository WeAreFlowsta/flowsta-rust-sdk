// Loads the Flowsta team checker (flowsta_teams_web.wasm) and asks it what
// people may do in an app. The module has no imports: it cannot reach the
// network, the disk or the page.

/** The longest history that is read, in bytes. */
export const SHOWN_MAX = 2 * 1024 * 1024;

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
     * long as the history is large, and much longer for one made up to be
     * slow: a server runs it in a worker with a limit on its memory, and
     * stops the worker when it takes too long.
     *
     * `question.known` is the last answer's `known`, or null for a team
     * that was never shown. It throws where `known` is left out: a store
     * that did not answer must not read as a team seen for the first time.
     */
    check(shown, question) {
      if (question.known === undefined) {
        throw new TypeError(
          "Say what was known of this team before, or null the first time.",
        );
      }
      if (shown.length > SHOWN_MAX) {
        return {
          ok: false,
          refused: "not_a_team",
          says: "This is too long to be a team's history.",
        };
      }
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
