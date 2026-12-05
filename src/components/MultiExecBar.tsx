import { memo, useMemo, useState, type FormEvent, type KeyboardEvent } from "react";
import { Layers, Play, Send, Square, X, Zap } from "lucide-react";
import type { Folder, MacroDefinition, SessionConfig, TerminalTab } from "../types/rustterm";

export interface MultiExecTabStatus {
  state: "ok" | "running" | "error" | "cancelled";
  detail: string;
}

interface MultiExecBarProps {
  terminalTabs: TerminalTab[];
  folders: Folder[];
  sessions: SessionConfig[];
  selectedTabIds: Set<string>;
  liveSync: boolean;
  macros: MacroDefinition[];
  activeMacroRunId: string | null;
  tabStatus: Record<string, MultiExecTabStatus>;
  onToggleTab: (tabId: string) => void;
  onSelectAll: () => void;
  onSelectNone: () => void;
  onSelectByFolder: (folderId: string) => void;
  onToggleLiveSync: () => void;
  onSendCommand: (command: string) => void;
  onSendCtrlC: () => void;
  onRunMacro: (macro: MacroDefinition) => void;
  onCancelMacro: () => void;
  onExit: () => void;
}

function MultiExecBarImpl({
  terminalTabs,
  folders,
  sessions,
  selectedTabIds,
  liveSync,
  macros,
  activeMacroRunId,
  tabStatus,
  onToggleTab,
  onSelectAll,
  onSelectNone,
  onSelectByFolder,
  onToggleLiveSync,
  onSendCommand,
  onSendCtrlC,
  onRunMacro,
  onCancelMacro,
  onExit,
}: MultiExecBarProps) {
  const [command, setCommand] = useState("");
  const [history, setHistory] = useState<string[]>([]);
  const [historyIdx, setHistoryIdx] = useState<number>(-1);
  const [selectedMacroId, setSelectedMacroId] = useState<string>("");
  const [folderFilter, setFolderFilter] = useState<string>("");

  const foldersWithOpenTabs = useMemo(() => {
    const sessById = new Map(sessions.map((s) => [s.id, s]));
    const folderIdsInUse = new Set<string>();
    for (const tab of terminalTabs) {
      const fid = tab.sessionConfig?.folderId ?? sessById.get(tab.sessionId)?.folderId ?? null;
      if (fid) folderIdsInUse.add(fid);
    }
    return folders.filter((f) => folderIdsInUse.has(f.id));
  }, [terminalTabs, folders, sessions]);

  const effectiveMacroId =
    selectedMacroId && macros.some((m) => m.id === selectedMacroId)
      ? selectedMacroId
      : macros[0]?.id ?? "";

  const selectedCount = terminalTabs.filter(
    (t) => selectedTabIds.has(t.id) && t.status === "connected"
  ).length;

  const handleComposerSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!command.trim()) return;
    const cmd = command;
    setHistory((prev) => [cmd, ...prev.filter((item) => item !== cmd)].slice(0, 50));
    setHistoryIdx(-1);
    setCommand("");
    onSendCommand(cmd);
  };

  const handleCommandKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "ArrowUp") {
      if (history.length === 0) return;
      e.preventDefault();
      const nextIdx = Math.min(historyIdx + 1, history.length - 1);
      setHistoryIdx(nextIdx);
      setCommand(history[nextIdx]);
    } else if (e.key === "ArrowDown") {
      if (historyIdx < 0) return;
      e.preventDefault();
      const nextIdx = historyIdx - 1;
      setHistoryIdx(nextIdx);
      setCommand(nextIdx < 0 ? "" : history[nextIdx]);
    }
  };

  return (
    <div
      className="multiexec-panel"
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          e.stopPropagation();
          onExit();
        }
      }}
    >
      <div className="multiexec-row">
        <span style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 12, fontWeight: 700, color: "#fbbf24" }}>
          <Layers size={14} />
          Multi-Exec ({selectedCount}/{terminalTabs.length})
        </span>

        <button
          type="button"
          className={`btn ${liveSync ? "btn-primary" : "btn-secondary"}`}
          style={{ padding: "3px 8px", fontSize: 11 }}
          onClick={onToggleLiveSync}
          title="When ON, typing inside any checked terminal broadcasts to all checked terminals. When OFF, only the Command/Macro bar below broadcasts."
        >
          <Zap size={11} />
          {liveSync ? "Live Sync: ON" : "Composer Only (Safe)"}
        </button>

        <div style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
          <button
            type="button"
            className="btn btn-secondary"
            style={{ padding: "3px 7px", fontSize: 10 }}
            onClick={onSelectAll}
          >
            All
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            style={{ padding: "3px 7px", fontSize: 10 }}
            onClick={onSelectNone}
          >
            None
          </button>
          {foldersWithOpenTabs.length > 0 && (
            <select
              className="form-input"
              aria-label="Select tabs by folder"
              style={{ width: "auto", padding: "3px 6px", fontSize: 10 }}
              value={folderFilter}
              onChange={(e) => {
                const fid = e.target.value;
                setFolderFilter("");
                if (fid) onSelectByFolder(fid);
              }}
            >
              <option value="">By Folder...</option>
              {foldersWithOpenTabs.map((f) => (
                <option key={f.id} value={f.id}>
                  {f.name}
                </option>
              ))}
            </select>
          )}
        </div>

        <div className="multiexec-chips">
          {terminalTabs.length === 0 ? (
            <span style={{ fontSize: 11, color: "var(--text-muted)" }}>
              No open terminal tabs (SFTP/FTP/RDP/VNC excluded)
            </span>
          ) : (
            terminalTabs.map((t) => {
              const checked = selectedTabIds.has(t.id);
              const st = tabStatus[t.id];
              const disconnected = t.status !== "connected";
              return (
                <button
                  key={t.id}
                  type="button"
                  className={`multiexec-chip ${checked ? "selected" : ""} ${disconnected ? "disconnected" : ""}`}
                  onClick={() => onToggleTab(t.id)}
                  title={
                    st?.detail
                      ? `${t.title} — ${st.detail}`
                      : disconnected
                        ? `${t.title} (${t.status})`
                        : `Click to ${checked ? "exclude" : "include"} ${t.title}`
                  }
                >
                  <span className={`dot ${disconnected ? "red" : t.protocol === "local" ? "cyan" : "green"}`} />
                  <span>{checked ? "✓ " : ""}{t.title}</span>
                  {st && (
                    <span
                      className={`multiexec-status ${
                        st.state === "ok"
                          ? "multiexec-status-ok"
                          : st.state === "running"
                            ? "multiexec-status-run"
                            : "multiexec-status-err"
                      }`}
                    >
                      {st.state === "ok"
                        ? "OK"
                        : st.state === "running"
                          ? st.detail
                          : st.state === "cancelled"
                            ? "Stop"
                            : "Err"}
                    </span>
                  )}
                </button>
              );
            })
          )}
        </div>

        <button
          type="button"
          className="btn btn-secondary"
          style={{ padding: "3px 9px", fontSize: 11, marginLeft: "auto" }}
          onClick={onExit}
        >
          <X size={12} /> Exit
        </button>
      </div>

      <div className="multiexec-row">
        <form
          onSubmit={handleComposerSubmit}
          style={{ display: "flex", alignItems: "center", gap: 6, flex: 1, minWidth: 260 }}
        >
          <label
            htmlFor="multiexec-cmd-input"
            className="form-label"
            style={{ margin: 0, whiteSpace: "nowrap", fontSize: 11 }}
          >
            Broadcast Command
          </label>
          <input
            id="multiexec-cmd-input"
            className="form-input mono"
            style={{ flex: 1, padding: "4px 8px", fontSize: 12 }}
            value={command}
            onChange={(e) => setCommand(e.target.value)}
            onKeyDown={handleCommandKeyDown}
          />
          <button
            type="submit"
            className="btn btn-primary"
            style={{ padding: "4px 10px", fontSize: 11 }}
            disabled={selectedCount === 0 || !command.trim()}
          >
            <Send size={11} /> Send
          </button>
          <button
            type="button"
            className="btn btn-danger"
            style={{ padding: "4px 8px", fontSize: 11 }}
            disabled={selectedCount === 0}
            title="Send Ctrl+C (\x03) to all selected terminal tabs"
            onClick={onSendCtrlC}
          >
            Ctrl+C
          </button>
        </form>

        <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
          <label
            htmlFor="multiexec-macro-select"
            className="form-label"
            style={{ margin: 0, whiteSpace: "nowrap", fontSize: 11 }}
          >
            Macro
          </label>
          <select
            id="multiexec-macro-select"
            className="form-input"
            style={{ width: 170, padding: "4px 6px", fontSize: 11 }}
            value={effectiveMacroId}
            disabled={macros.length === 0}
            onChange={(e) => setSelectedMacroId(e.target.value)}
          >
            {macros.length === 0 ? (
              <option value="">No saved macros</option>
            ) : (
              macros.map((m) => (
                <option key={m.id} value={m.id}>
                  {m.name}
                </option>
              ))
            )}
          </select>
          {activeMacroRunId ? (
            <button
              type="button"
              className="btn btn-danger"
              style={{ padding: "4px 9px", fontSize: 11 }}
              onClick={onCancelMacro}
            >
              <Square size={11} /> Stop
            </button>
          ) : (
            <button
              type="button"
              className="btn btn-secondary"
              style={{ padding: "4px 9px", fontSize: 11 }}
              disabled={selectedCount === 0 || !effectiveMacroId}
              onClick={() => {
                const chosen = macros.find((m) => m.id === effectiveMacroId);
                if (chosen) onRunMacro(chosen);
              }}
            >
              <Play size={11} /> Run Macro
            </button>
          )}
        </div>
      </div>
    </div>
  );
}

export const MultiExecBar = memo(MultiExecBarImpl);
