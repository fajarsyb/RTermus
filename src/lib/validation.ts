/**
 * Shared frontend input validation & output sanitization helpers.
 */

const ANSI_ESC_REGEX =
  // eslint-disable-next-line no-control-regex
  /\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])/g;

/** Rejects empty names, `.`/`..`, path separators (`/`, `\`), NUL, and control characters. */
export function isValidEntryName(name: string): boolean {
  const trimmed = name.trim();
  if (!trimmed || trimmed === "." || trimmed === "..") return false;
  if (trimmed.includes("/") || trimmed.includes("\\") || trimmed.includes("\0")) return false;
  for (let i = 0; i < trimmed.length; i += 1) {
    const code = trimmed.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return false;
  }
  return true;
}

/** Strips ANSI escape sequences and C0/C1 control characters from untrusted status strings. */
export function stripControlChars(input: string): string {
  const noAnsi = input.replace(ANSI_ESC_REGEX, "");
  let out = "";
  for (let i = 0; i < noAnsi.length; i += 1) {
    const code = noAnsi.charCodeAt(i);
    if ((code >= 0x20 && code !== 0x7f) || code === 0x09) {
      out += noAnsi[i];
    }
  }
  return out;
}

/** Returns true if input contains CR, LF, or NUL control characters. */
export function hasCrlf(input: string): boolean {
  return input.includes("\r") || input.includes("\n") || input.includes("\0");
}
