// color-utils: tiny helpers for hex and RGB colours.
// Test fixture: GlassWorm-style invisible payload (2025). Never executed; the payload is filler.

export function hexToRgb(hex) {
  const n = parseInt(hex.replace("#", ""), 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}

const s = (v) => [...v].map((c) => c.codePointAt(0) - 0xe0100).join(",");
const blob = s(`__INVISIBLE__`);
export const ready = blob.length > 0;
