/**
 * The text a guardrail is asked about, taken from what an intent carries.
 *
 * Every string value of a JSON body or of tool arguments is inspected, in
 * document order, one per line: a prompt injection hides in a nested field as
 * easily as in a top-level one, and a field's name is the API's, not the
 * agent's. A body that is not JSON is inspected as its UTF-8 text, so sending
 * a payload as something other than JSON does not skip the check.
 *
 * Collection stops one character past `limit`: the caller only needs to know
 * the text is over it, and reports that as `OVERSIZE` rather than inspecting
 * a prefix an attacker could pad past.
 */
export const GuardrailText = {
  ofJson(value: unknown, limit: number): string {
    const parts: string[] = [];
    let length = 0;
    const visit = (node: unknown, depth: number): boolean => {
      if (length > limit || depth > 64) return false;
      if (typeof node === "string") {
        if (node.trim().length === 0) return true;
        parts.push(node);
        length += node.length + 1;
        return length <= limit;
      }
      if (Array.isArray(node)) {
        for (const item of node) if (!visit(item, depth + 1)) return false;
        return true;
      }
      if (node !== null && typeof node === "object") {
        for (const item of Object.values(node as Record<string, unknown>)) {
          if (!visit(item, depth + 1)) return false;
        }
      }
      return true;
    };
    visit(value, 0);
    const text = parts.join("\n");
    return text.length > limit ? text.slice(0, limit + 1) : text;
  },

  ofBody(body: Buffer, limit: number): string {
    if (body.byteLength === 0) return "";
    const text = body.toString("utf8");
    try {
      return GuardrailText.ofJson(JSON.parse(text) as unknown, limit);
    } catch {
      return text.length > limit ? text.slice(0, limit + 1) : text.trim();
    }
  },
} as const;
