import type { JsonObject } from "../intent/JsonValue.js";

const MAX_TEMPLATE_PLACEHOLDERS = 16;
const MAX_TARGET_LENGTH = 500;

/**
 * Fills an operator's target template from a tool call's validated
 * arguments, by a single linear scan: `shop:order:{orderId}` becomes
 * `shop:order:1001`.
 *
 * The same rule `McpGuard` binds an MCP tool's target by. Deliberately not a
 * regular expression: the template is the operator's, but the values put
 * into it are the model's, and a scan has nothing to backtrack over. A
 * placeholder naming an argument the call did not carry, an argument that is
 * not a scalar, an empty value and an unbalanced brace are each a refusal
 * (null), never a target with a hole in it.
 */
export function fillToolTarget(template: string, args: JsonObject): string | null {
  let out = "";
  let placeholders = 0;
  for (let at = 0; at < template.length; at += 1) {
    const character = template[at];
    if (character !== "{") {
      if (character === "}") return null;
      out += character;
      continue;
    }
    const close = template.indexOf("}", at + 1);
    if (close === -1) return null;
    placeholders += 1;
    if (placeholders > MAX_TEMPLATE_PLACEHOLDERS) return null;
    const name = template.slice(at + 1, close);
    if (name.length === 0 || !Object.hasOwn(args, name)) return null;
    const value = args[name];
    if (typeof value === "string" && value.length > 0) out += value;
    else if (typeof value === "number" && Number.isFinite(value)) out += String(value);
    else if (typeof value === "boolean") out += String(value);
    else return null;
    at = close;
  }
  return out.length === 0 || out.length > MAX_TARGET_LENGTH ? null : out;
}
