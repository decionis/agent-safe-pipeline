import { readFileSync } from "node:fs";
import { repositoryPath } from "./RepositoryRoot.js";

type Schema = Readonly<Record<string, unknown>>;

/**
 * The keywords the BEAP v1.0 schemas use, and the only ones this validator
 * knows. A schema that uses any other keyword is refused rather than
 * half-checked, so a later edit to the published schema cannot make a test
 * pass by being ignored.
 */
const KNOWN = new Set([
  "$schema",
  "$id",
  "$ref",
  "$defs",
  "title",
  "description",
  "type",
  "const",
  "enum",
  "required",
  "properties",
  "additionalProperties",
  "oneOf",
  "pattern",
  "minLength",
  "maxLength",
  "minimum",
  "maxItems",
  "items",
  "format",
]);

/** RFC 3339 `date-time`, which JSON Schema's `format` names; asserted here, not only annotated. */
const DATE_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;

function typeOf(value: unknown): string {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  if (typeof value === "number") return Number.isInteger(value) ? "integer" : "number";
  return typeof value;
}

function matchesType(value: unknown, type: string): boolean {
  const actual = typeOf(value);
  return actual === type || (type === "number" && actual === "integer");
}

/**
 * A small JSON Schema 2020-12 validator for the subset the BEAP v1.0
 * profile's schemas use, so its effect record can be held to the published
 * file itself without a new dependency. It returns every violation, each as
 * a JSON pointer and the keyword it broke; an empty list is a valid
 * instance.
 */
export function schemaErrors(root: Schema, value: unknown): readonly string[] {
  return errorsAgainst(root, root, value, "");
}

function errorsAgainst(root: Schema, at: Schema, value: unknown, from: string): string[] {
  const errors: string[] = [];
  const resolve = (reference: string): Schema => {
    if (!reference.startsWith("#/$defs/")) throw new Error(`SCHEMA_REF_UNSUPPORTED: ${reference}`);
    const definitions = root["$defs"] as Record<string, Schema> | undefined;
    const target = definitions?.[reference.slice("#/$defs/".length)];
    if (target === undefined) throw new Error(`SCHEMA_REF_UNKNOWN: ${reference}`);
    return target;
  };
  const check = (schema: Schema, instance: unknown, path: string): void => {
    for (const keyword of Object.keys(schema)) {
      if (!KNOWN.has(keyword)) throw new Error(`SCHEMA_KEYWORD_UNSUPPORTED: ${keyword}`);
    }
    const fail = (keyword: string): void => {
      errors.push(`${path || "/"} ${keyword}`);
    };
    if (typeof schema["$ref"] === "string") check(resolve(schema["$ref"]), instance, path);
    const type = schema["type"];
    if (type !== undefined) {
      const types = Array.isArray(type) ? (type as string[]) : [type as string];
      if (!types.some((candidate) => matchesType(instance, candidate))) {
        fail("type");
        return;
      }
    }
    if ("const" in schema && JSON.stringify(schema["const"]) !== JSON.stringify(instance)) {
      fail("const");
    }
    if (Array.isArray(schema["enum"]) && !(schema["enum"] as unknown[]).includes(instance)) {
      fail("enum");
    }
    if (Array.isArray(schema["oneOf"])) {
      const passing = (schema["oneOf"] as Schema[]).filter(
        (branch) => errorsAgainst(root, branch, instance, path).length === 0,
      ).length;
      if (passing !== 1) fail("oneOf");
    }
    if (typeof instance === "string") {
      if (
        typeof schema["pattern"] === "string" &&
        !new RegExp(schema["pattern"], "u").test(instance)
      ) {
        fail("pattern");
      }
      const length = [...instance].length;
      if (typeof schema["minLength"] === "number" && length < schema["minLength"])
        fail("minLength");
      if (typeof schema["maxLength"] === "number" && length > schema["maxLength"])
        fail("maxLength");
      if (
        schema["format"] === "date-time" &&
        !(DATE_TIME.test(instance) && !Number.isNaN(Date.parse(instance)))
      ) {
        fail("format");
      }
    }
    if (typeof instance === "number" && typeof schema["minimum"] === "number") {
      if (instance < schema["minimum"]) fail("minimum");
    }
    if (Array.isArray(instance)) {
      if (typeof schema["maxItems"] === "number" && instance.length > schema["maxItems"]) {
        fail("maxItems");
      }
      const items = schema["items"] as Schema | undefined;
      if (items !== undefined) {
        instance.forEach((item, index) => check(items, item, `${path}/${index}`));
      }
    }
    if (typeOf(instance) === "object") {
      const object = instance as Record<string, unknown>;
      const properties = (schema["properties"] ?? {}) as Record<string, Schema>;
      for (const key of (schema["required"] ?? []) as string[]) {
        if (!(key in object)) errors.push(`${path}/${key} required`);
      }
      for (const [key, entry] of Object.entries(object)) {
        const property = properties[key];
        if (property !== undefined) {
          check(property, entry, `${path}/${key}`);
        } else if (schema["additionalProperties"] === false) {
          errors.push(`${path}/${key} additionalProperties`);
        }
      }
    }
  };
  check(at, value, from);
  return errors;
}

/** A published BEAP v1.0 schema, read from the repository's mirror of the profile. */
export function beapSchema(name: string): Schema {
  return JSON.parse(
    readFileSync(repositoryPath("profiles", "beap", "v1.0", "schemas", name), "utf8"),
  ) as Schema;
}

/** Every way a record breaks the BEAP v1.0 effect-evidence schema; none for a valid one. */
export function effectEvidenceErrors(value: unknown): readonly string[] {
  return schemaErrors(beapSchema("effect-evidence.schema.json"), value);
}

/** A BEAP v1.0 example instance, as published with the profile. */
export function beapExample(name: string): unknown {
  return JSON.parse(
    readFileSync(repositoryPath("profiles", "beap", "v1.0", "examples", name), "utf8"),
  ) as unknown;
}
