// Adapted from @typebook/json (Apache-2.0)

/** Only complete object/array documents qualify; scalar-looking strings stay strings. */
export function structuredString(value: string): object | null {
  if (value.length > 512_000) return null;
  const text = value.trim();
  if (!text.startsWith("{") && !text.startsWith("[")) return null;
  try {
    const parsed: unknown = JSON.parse(text);
    if (parsed !== null && typeof parsed === "object") return parsed;
  } catch {
    // Text can begin with a brace without being a JSON document.
  }
  return null;
}
