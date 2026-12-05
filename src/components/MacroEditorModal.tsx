import { useEffect, useState, type FormEvent } from "react";
import { ArrowDown, ArrowUp, Keyboard, Play, Plus, Save, Trash2, X } from "lucide-react";
import type { MacroDefinition, MacroStep } from "../types/rustterm";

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

interface MacroEditorModalProps {
  initial: MacroDefinition | null;
  onSave: (def: MacroDefinition) => Promise<void> | void;
  onClose: () => void;
}

const SEND_TOKEN_CHIPS = ["<ENTER>", "<TAB>", "<CTRL+C>", "<ESC>", "${HOST}"];

export function MacroEditorModal({ initial, onSave, onClose }: MacroEditorModalProps) {
  const [name, setName] = useState(initial?.name ?? "");
  const [category, setCategory] = useState(initial?.category ?? "General");
  const [hotkey, setHotkey] = useState<string>(initial?.hotkey ?? "");
  const [capturingHotkey, setCapturingHotkey] = useState(false);
  const [interStepDelay, setInterStepDelay] = useState(
    String(initial?.inter_step_delay_ms ?? 100)
  );
  const [steps, setSteps] = useState<MacroStep[]>(
    initial && initial.steps.length > 0
      ? initial.steps.map((s) => ({ ...s }))
      : [{ type: "send", payload: "<ENTER>" }]
  );
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!capturingHotkey) return;
    const onKeyDown = (e: KeyboardEvent) => {
      e.preventDefault();
      e.stopPropagation();
      if (e.key === "Escape" && !e.metaKey && !e.ctrlKey && !e.altKey) {
        setCapturingHotkey(false);
        return;
      }
      const combo = normalizeKeyboardCombo(e);
      if (combo) {
        setHotkey(combo);
        setCapturingHotkey(false);
      }
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, [capturingHotkey]);

  const updateStep = (idx: number, next: MacroStep) => {
    setSteps((prev) => prev.map((s, i) => (i === idx ? next : s)));
  };

  const moveStep = (idx: number, dir: -1 | 1) => {
    setSteps((prev) => {
      const target = idx + dir;
      if (target < 0 || target >= prev.length) return prev;
      const copy = [...prev];
      const [item] = copy.splice(idx, 1);
      copy.splice(target, 0, item);
      return copy;
    });
  };

  const removeStep = (idx: number) => {
    setSteps((prev) => prev.filter((_, i) => i !== idx));
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!name.trim()) {
      setError("Macro name is required.");
      return;
    }
    if (steps.length === 0) {
      setError("Add at least one macro step.");
      return;
    }
    const parsedDelay = Math.max(0, Number(interStepDelay) || 0);
    const def: MacroDefinition = {
      id: initial?.id && initial.id.trim() ? initial.id : `mac-${Date.now()}`,
      name: name.trim(),
      category: category.trim() || "General",
      hotkey: hotkey.trim() ? hotkey.trim() : null,
      inter_step_delay_ms: parsedDelay,
      steps,
    };
    setSaving(true);
    try {
      await onSave(def);
    } catch (err) {
      setError(String(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal-card"
        style={{ maxWidth: 680, maxHeight: "88vh", display: "flex", flexDirection: "column" }}
        onClick={(e) => e.stopPropagation()}
      >
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            paddingBottom: 10,
            borderBottom: "1px solid var(--border-subtle)",
          }}
        >
          <span style={{ fontWeight: 700, fontSize: 15 }}>
            {initial?.id ? "Edit Macro" : "New Multi-Step Macro"}
          </span>
          <button type="button" className="tab-close" onClick={onClose} aria-label="Close macro editor">
            <X size={16} />
          </button>
        </div>

        <form
          onSubmit={handleSubmit}
          style={{ display: "flex", flexDirection: "column", gap: 12, overflowY: "auto", paddingTop: 10 }}
        >
          <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr", gap: 10 }}>
            <div className="form-field">
              <label className="form-label" htmlFor="macro-name-input">
                Macro Name
              </label>
              <input
                id="macro-name-input"
                className="form-input"
                value={name}
                onChange={(e) => setName(e.target.value)}
                required
              />
            </div>
            <div className="form-field">
              <label className="form-label" htmlFor="macro-category-input">
                Category
              </label>
              <input
                id="macro-category-input"
                className="form-input"
                value={category}
                onChange={(e) => setCategory(e.target.value)}
              />
            </div>
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
            <div className="form-field">
              <label className="form-label" htmlFor="macro-hotkey-btn">
                Hotkey (optional)
              </label>
              <div style={{ display: "flex", gap: 6 }}>
                <button
                  id="macro-hotkey-btn"
                  type="button"
                  className={`btn ${capturingHotkey ? "btn-primary" : "btn-secondary"}`}
                  style={{ flex: 1, justifyContent: "flex-start", fontSize: 11 }}
                  onClick={() => setCapturingHotkey((v) => !v)}
                >
                  <Keyboard size={13} />
                  {capturingHotkey
                    ? "Press modifier + key (Esc to cancel)..."
                    : hotkey || "Click to assign hotkey"}
                </button>
                {hotkey && (
                  <button
                    type="button"
                    className="btn btn-secondary"
                    style={{ padding: "5px 8px", fontSize: 11 }}
                    onClick={() => setHotkey("")}
                  >
                    Clear
                  </button>
                )}
              </div>
            </div>

            <div className="form-field">
              <label className="form-label" htmlFor="macro-delay-input">
                Inter-Step Delay (ms)
              </label>
              <input
                id="macro-delay-input"
                type="number"
                min={0}
                max={60000}
                className="form-input mono"
                value={interStepDelay}
                onChange={(e) => setInterStepDelay(e.target.value)}
              />
            </div>
          </div>

          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <span className="form-label" style={{ margin: 0 }}>
              Steps ({steps.length})
            </span>
            <div style={{ display: "flex", gap: 6 }}>
              <button
                type="button"
                className="btn btn-secondary"
                style={{ padding: "4px 8px", fontSize: 11 }}
                onClick={() => setSteps((prev) => [...prev, { type: "send", payload: "<ENTER>" }])}
              >
                <Plus size={11} /> Send
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                style={{ padding: "4px 8px", fontSize: 11 }}
                onClick={() =>
                  setSteps((prev) => [...prev, { type: "wait_for", pattern: "#", timeout_ms: 5000 }])
                }
              >
                <Plus size={11} /> WaitFor
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                style={{ padding: "4px 8px", fontSize: 11 }}
                onClick={() => setSteps((prev) => [...prev, { type: "delay", ms: 500 }])}
              >
                <Plus size={11} /> Delay
              </button>
            </div>
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: 8, maxHeight: 280, overflowY: "auto" }}>
            {steps.map((step, idx) => (
              <div key={idx} className="macro-step-row">
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 6 }}>
                  <span className="proto-badge local">
                    #{idx + 1} · {step.type === "send" ? "SEND" : step.type === "wait_for" ? "WAIT FOR" : "DELAY"}
                  </span>
                  <div style={{ display: "flex", gap: 4 }}>
                    <button
                      type="button"
                      className="tab-close"
                      disabled={idx === 0}
                      title="Move up"
                      onClick={() => moveStep(idx, -1)}
                    >
                      <ArrowUp size={12} />
                    </button>
                    <button
                      type="button"
                      className="tab-close"
                      disabled={idx === steps.length - 1}
                      title="Move down"
                      onClick={() => moveStep(idx, 1)}
                    >
                      <ArrowDown size={12} />
                    </button>
                    <button
                      type="button"
                      className="tab-close"
                      title="Remove step"
                      onClick={() => removeStep(idx)}
                    >
                      <Trash2 size={12} />
                    </button>
                  </div>
                </div>

                {step.type === "send" && (
                  <div className="form-field">
                    <label className="form-label" htmlFor={`macro-step-send-${idx}`}>
                      Command Payload (supports ${"{VAR}"}, &lt;ENTER&gt;, &lt;TAB&gt;, &lt;CTRL+C&gt;, &lt;ESC&gt;)
                    </label>
                    <input
                      id={`macro-step-send-${idx}`}
                      className="form-input mono"
                      value={step.payload}
                      onChange={(e) => updateStep(idx, { type: "send", payload: e.target.value })}
                    />
                    <div style={{ display: "flex", gap: 4, flexWrap: "wrap", marginTop: 2 }}>
                      {SEND_TOKEN_CHIPS.map((tok) => (
                        <button
                          key={tok}
                          type="button"
                          className="token-chip"
                          onClick={() =>
                            updateStep(idx, { type: "send", payload: `${step.payload}${tok}` })
                          }
                        >
                          {tok}
                        </button>
                      ))}
                    </div>
                  </div>
                )}

                {step.type === "wait_for" && (
                  <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr", gap: 8 }}>
                    <div className="form-field">
                      <label className="form-label" htmlFor={`macro-step-wait-${idx}`}>
                        Expected Prompt Pattern
                      </label>
                      <input
                        id={`macro-step-wait-${idx}`}
                        className="form-input mono"
                        value={step.pattern}
                        onChange={(e) =>
                          updateStep(idx, {
                            type: "wait_for",
                            pattern: e.target.value,
                            timeout_ms: step.timeout_ms,
                          })
                        }
                      />
                    </div>
                    <div className="form-field">
                      <label className="form-label" htmlFor={`macro-step-to-${idx}`}>
                        Timeout (ms)
                      </label>
                      <input
                        id={`macro-step-to-${idx}`}
                        type="number"
                        min={100}
                        max={120000}
                        className="form-input mono"
                        value={step.timeout_ms}
                        onChange={(e) =>
                          updateStep(idx, {
                            type: "wait_for",
                            pattern: step.pattern,
                            timeout_ms: Math.max(100, Number(e.target.value) || 5000),
                          })
                        }
                      />
                    </div>
                  </div>
                )}

                {step.type === "delay" && (
                  <div className="form-field">
                    <label className="form-label" htmlFor={`macro-step-delay-${idx}`}>
                      Delay (ms)
                    </label>
                    <input
                      id={`macro-step-delay-${idx}`}
                      type="number"
                      min={10}
                      max={60000}
                      className="form-input mono"
                      value={step.ms}
                      onChange={(e) =>
                        updateStep(idx, {
                          type: "delay",
                          ms: Math.max(10, Number(e.target.value) || 500),
                        })
                      }
                    />
                  </div>
                )}
              </div>
            ))}
          </div>

          {error && <div style={{ fontSize: 12, color: "var(--status-red)" }}>{error}</div>}

          <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, paddingTop: 6 }}>
            <button type="button" className="btn btn-secondary" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={saving}>
              <Save size={13} /> {saving ? "Saving..." : "Save Macro"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

interface MacroVarPromptModalProps {
  macro: MacroDefinition;
  defaults: Record<string, string>;
  targetCount: number;
  onConfirm: (vars: Record<string, string>) => void;
  onClose: () => void;
}

export function MacroVarPromptModal({
  macro,
  defaults,
  targetCount,
  onConfirm,
  onClose,
}: MacroVarPromptModalProps) {
  const varNames = extractMacroVariables(macro);
  const [values, setValues] = useState<Record<string, string>>(() => {
    const init: Record<string, string> = {};
    for (const v of varNames) {
      init[v] = defaults[v] ?? "";
    }
    return init;
  });

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    onConfirm(values);
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card" style={{ maxWidth: 440 }} onClick={(e) => e.stopPropagation()}>
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            paddingBottom: 10,
            borderBottom: "1px solid var(--border-subtle)",
          }}
        >
          <span style={{ fontWeight: 700, fontSize: 14 }}>
            Macro Variables · {macro.name}
          </span>
          <button type="button" className="tab-close" onClick={onClose} aria-label="Close variable prompt">
            <X size={15} />
          </button>
        </div>

        <form onSubmit={handleSubmit} style={{ display: "flex", flexDirection: "column", gap: 10, paddingTop: 10 }}>
          <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
            Running on {targetCount} terminal tab{targetCount === 1 ? "" : "s"}. Enter variable values below:
          </div>

          {varNames.map((v, i) => (
            <div key={v} className="form-field">
              <label className="form-label mono" htmlFor={`macro-var-${v}`}>
                ${"{"}
                {v}
                {"}"}
              </label>
              <input
                id={`macro-var-${v}`}
                className="form-input mono"
                value={values[v] ?? ""}
                onChange={(e) => setValues((prev) => ({ ...prev, [v]: e.target.value }))}
                autoFocus={i === 0}
              />
            </div>
          ))}

          <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, paddingTop: 4 }}>
            <button type="button" className="btn btn-secondary" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary">
              <Play size={13} /> Run Macro
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
