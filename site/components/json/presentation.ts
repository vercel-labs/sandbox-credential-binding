// Adapted from @typebook/json (Apache-2.0)
import { structuredString } from "./structured-string";

export function stringCanGroup(value: string): boolean {
  return (
    value.length <= 80 && !/[\p{Cc}\u2028\u2029]/u.test(value) && structuredString(value) === null
  );
}

export type JsonInlinePart = {
  readonly text: string;
  readonly kind: "key" | "string" | "number" | "boolean" | "null" | "punctuation";
};

export function primitiveText(value: unknown): string {
  if (typeof value === "string") return JSON.stringify(value);
  if (Object.is(value, -0)) return "-0";
  return String(value);
}

export function primitiveKind(value: unknown): JsonInlinePart["kind"] {
  if (value === null) return "null";
  if (typeof value === "string") return "string";
  if (typeof value === "number") return "number";
  if (typeof value === "boolean") return "boolean";
  return "punctuation";
}

/** Bound preview work independently of the size of a payload. */
export function inlineParts(value: unknown): readonly JsonInlinePart[] | null {
  let remaining = 24;
  let characters = 0;
  const parts: JsonInlinePart[] = [];

  function visit(current: unknown, depth: number): boolean {
    if (--remaining < 0 || depth > 3 || nonJsonValueLabel(current) !== null) return false;
    if (typeof current === "string" && !stringCanGroup(current)) return false;

    if (current === null || typeof current !== "object") {
      const text = primitiveText(current);
      characters += text.length;
      if (characters > 480) return false;
      parts.push({ text, kind: primitiveKind(current) });
      return true;
    }

    const entries = Object.entries(current);
    if (entries.length > 6) return false;
    const array = Array.isArray(current);
    let opening = "{ ";
    let closing = " }";
    if (array) {
      opening = "[";
      closing = "]";
    }
    parts.push({ text: opening, kind: "punctuation" });

    for (const [index, [key, child]] of entries.entries()) {
      if (index > 0) parts.push({ text: ", ", kind: "punctuation" });
      if (!array) {
        parts.push({ text: key + ": ", kind: "key" });
        characters += key.length + 2;
      }
      if (!visit(child, depth + 1)) return false;
    }

    parts.push({ text: closing, kind: "punctuation" });
    return true;
  }

  if (visit(value, 0)) return parts;
  return null;
}

export type ReadableStringPart =
  | { readonly kind: "text"; readonly text: string }
  | {
      readonly kind: "control";
      readonly text: string;
      readonly original: string;
    };

/** Readability is a display projection. Copying continues to use the original value. */
export function readableStringParts(value: string): readonly ReadableStringPart[] {
  const parts: ReadableStringPart[] = [];
  let start = 0;
  for (const match of value.matchAll(/\r\n|[\p{Cc}\u2028\u2029]/gu)) {
    parts.push({ kind: "text", text: value.slice(start, match.index) });
    const control = match[0];
    if (control === "\t" || control === "\n") {
      parts.push({ kind: "text", text: control });
    } else if (control === "\r\n" || control === "\u2028" || control === "\u2029") {
      parts.push({ kind: "text", text: "\n" });
    } else {
      let text = `U+${control.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}`;
      if (control === "\r") text = "CR";
      if (control === "\b") text = "BS";
      if (control === "\u001b") text = "ESC";
      parts.push({ kind: "control", text, original: control });
    }
    start = match.index + control.length;
  }
  parts.push({ kind: "text", text: value.slice(start) });
  return parts;
}

export function collectionLabel(value: object): string {
  const count = Object.keys(value).length;
  if (Array.isArray(value)) {
    if (count === 1) return "[ 1 item ]";
    return `[ ${count} items ]`;
  }
  if (count === 1) return "{ 1 field }";
  return `{ ${count} fields }`;
}

export function collectionPreviews(value: object): readonly string[] {
  if (Array.isArray(value)) return [];
  const entries = Object.keys(value);
  const keys = entries.slice(0, 6);
  const previews: string[] = [];
  for (let length = keys.length; length > 0; length--) {
    let names = keys.slice(0, length).join(", ");
    if (length < entries.length) names += ", …";
    previews.push(`{ ${names} }`);
  }
  return previews;
}

/** Recorded values may include types that JSON cannot represent faithfully. */
export function nonJsonValueLabel(value: unknown): string | null {
  if (typeof value === "bigint") return `${value}n · bigint`;
  if (value === undefined) return "undefined";
  if (Object.is(value, -0)) return "-0 · negative zero";
  if (typeof value === "number" && !Number.isFinite(value)) return String(value);
  if (typeof value === "symbol" || typeof value === "function") return typeof value;
  if (value === null || typeof value !== "object") return null;
  if (Array.isArray(value)) {
    const keys = Object.keys(value);
    if (keys.length < value.length) return `Sparse array · length ${value.length}`;
    if (keys.some((key, index) => key !== String(index))) return "Array with additional properties";
    return null;
  }
  if (value instanceof Map) return `Map · ${value.size} entries`;
  if (value instanceof Set) return `Set · ${value.size} values`;
  if (value instanceof Date) {
    if (Number.isNaN(value.getTime())) return "Date · invalid date";
    return `Date · ${value.toISOString()}`;
  }
  if (value instanceof RegExp) return `RegExp · ${value}`;
  if (value instanceof URL) return `URL · ${value.href}`;
  if (value instanceof URLSearchParams) return `URLSearchParams · ${value}`;
  if (value instanceof ArrayBuffer) return `ArrayBuffer · ${value.byteLength} bytes`;
  if (ArrayBuffer.isView(value)) return `${value.constructor.name} · ${value.byteLength} bytes`;
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null)
    return `${value.constructor?.name ?? "Object"}`;
  return null;
}

/** Refuse JSON copies that would drop types, fields, or circular references. */
export function jsonCopyText(value: unknown): string | null {
  const ancestors = new Set<object>();
  function supported(current: unknown): boolean {
    if (nonJsonValueLabel(current) !== null) return false;
    if (current === null || typeof current !== "object") return true;
    if (ancestors.has(current) || Object.getOwnPropertySymbols(current).length > 0) return false;
    const keys = Object.keys(current);
    if (
      Array.isArray(current) &&
      (keys.length !== current.length || keys.some((key, index) => key !== String(index)))
    )
      return false;
    ancestors.add(current);
    const result = Object.values(current).every(supported);
    ancestors.delete(current);
    return result;
  }
  try {
    if (!supported(value)) return null;
    return JSON.stringify(value, null, 2) ?? null;
  } catch {
    return null;
  }
}
