import type { MacroDefinition } from "../types/rustterm";

const VAR_REGEX = /\$\{([A-Za-z0-9_]+)\}/g;

export function extractMacroVariables(def: MacroDefinition): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  const scan = (text: string) => {
    VAR_REGEX.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = VAR_REGEX.exec(text)) !== null) {
      const name = m[1];
      if (!seen.has(name)) {
        seen.add(name);
        out.push(name);
      }
    }
  };
  for (const step of def.steps) {
    if (step.type === "send") scan(step.payload);
    else if (step.type === "wait_for") scan(step.pattern);
  }
  return out;
}

export function expandSnippetTokens(command: string): string {
  return command
    .replace(/\r\n/g, "\r")
    .replace(/\n/g, "\r")
    .replace(/<ENTER>/g, "\r")
    .replace(/<TAB>/g, "\t")
    .replace(/<CTRL\+C>/g, "\x03")
    .replace(/<CTRL\+D>/g, "\x04")
    .replace(/<ESC>/g, "\x1b");
}

export function normalizeKeyboardCombo(e: KeyboardEvent): string | null {
  const ignoredKeys = new Set(["Shift", "Control", "Alt", "Meta", "CapsLock", "Dead"]);
  if (ignoredKeys.has(e.key)) return null;
  if (!e.metaKey && !e.ctrlKey && !e.altKey) return null;

  const parts: string[] = [];
  if (e.metaKey) parts.push("Cmd");
  if (e.ctrlKey) parts.push("Ctrl");
  if (e.altKey) parts.push("Alt");
  if (e.shiftKey) parts.push("Shift");

  let keyLabel = e.key;
  if (e.code.startsWith("Digit") && e.code.length === 6) {
    keyLabel = e.code.slice(5);
  } else if (e.code.startsWith("Key") && e.code.length === 4) {
    keyLabel = e.code.slice(3).toUpperCase();
  } else if (keyLabel.length === 1) {
    keyLabel = keyLabel.toUpperCase();
  }
  parts.push(keyLabel);
  return parts.join("+");
}
