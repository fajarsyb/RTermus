import { useEffect, useState } from "react";
import {
  ArrowUp,
  FileCode2,
  FilePlus,
  Folder as FolderIcon,
  FolderPlus,
  Pencil,
  PlugZap,
  RefreshCw,
  Send,
  Trash2,
} from "lucide-react";
import { isTauriRuntime, rusttermIpc } from "../lib/ipc";
import type { ConnectionStatus, SessionConfig, SftpEntry, TerminalTab } from "../types/rustterm";

interface FileBrowserViewProps {
  tab: TerminalTab;
  session?: SessionConfig;
  onStatusChange: (tabId: string, status: ConnectionStatus) => void;
  onCwdChange: (tabId: string, newCwd: string) => void;
  onEditRemoteFile: (entry: SftpEntry, path: string, protocol: "sftp" | "ftp", tabId: string) => void;
  onNotify: (msg: string) => void;
}

function parentPath(p: string): string {
  if (!p || p === "." || p === "/") return "/";
  const cleaned = p.replace(/\/+$/, "");
  const idx = cleaned.lastIndexOf("/");
  if (idx <= 0) return "/";
  return cleaned.slice(0, idx);
}

function joinRemote(base: string, name: string): string {
  if (!base || base === ".") return name;
  if (base === "/") return `/${name}`;
  return `${base.replace(/\/+$/, "")}/${name}`;
}

export function FileBrowserView({
  tab,
  session,
  onStatusChange,
  onCwdChange,
  onEditRemoteFile,
  onNotify,
}: FileBrowserViewProps) {
  const protocol = tab.protocol === "ftp" ? "ftp" : "sftp";
  const [connected, setConnected] = useState(false);
  const [connectNonce, setConnectNonce] = useState(0);
  const [refreshNonce, setRefreshNonce] = useState(0);
  const [pathInput, setPathInput] = useState(tab.cwd || "/");
  const [entries, setEntries] = useState<SftpEntry[]>([]);
  const [statusMessage, setStatusMessage] = useState<string>("Connecting...");
  const [selectedName, setSelectedName] = useState<string>("");

  // Inline action bar: mkdir | newfile | rename
  const [inlineAction, setInlineAction] = useState<
    null | { kind: "mkdir" } | { kind: "newfile" } | { kind: "rename"; oldName: string }
  >(null);
  const [inlineValue, setInlineValue] = useState("");

  // FTP raw command console
  const [rawCmd, setRawCmd] = useState("");
  const [rawOutput, setRawOutput] = useState<string | null>(null);

  useEffect(() => {
    setPathInput(tab.cwd || "/");
  }, [tab.cwd]);

  // Connect backend FTP or standalone SFTP session
  useEffect(() => {
    const native = isTauriRuntime();
    if (!native) {
      setConnected(false);
      setStatusMessage("Native Tauri runtime required.");
      onStatusChange(tab.id, "disconnected");
      return;
    }
    const cfg = session ?? tab.sessionConfig;
    if (!cfg?.host) {
      setConnected(false);
      setStatusMessage("Missing remote host configuration.");
      onStatusChange(tab.id, "disconnected");
      return;
    }

    let cancelled = false;
    setConnected(false);
    setStatusMessage(`Connecting to ${protocol.toUpperCase()} ${cfg.host}:${cfg.port ?? (protocol === "ftp" ? 21 : 22)}...`);
    onStatusChange(tab.id, "connecting");

    const connectPromise =
      protocol === "ftp"
        ? rusttermIpc.openFtpTab({
            tab_id: tab.id,
            host: cfg.host,
            port: cfg.port ?? 21,
            username: cfg.username,
            password: cfg.password,
            saved_session_id: cfg.id,
          })
        : rusttermIpc.openSftpTab({
            tab_id: tab.id,
            host: cfg.host,
            port: cfg.port ?? 22,
            username: cfg.username ?? "root",
            password: cfg.password,
            private_key_path: cfg.authType === "private_key" ? cfg.keyPath : undefined,
            use_agent: cfg.authType === "agent",
            saved_session_id: cfg.id,
            legacy_compat: cfg.legacyCompat,
          });

    connectPromise
      .then((res) => {
        if (cancelled) return;
        const startDir = cfg.remotePath?.trim() || res.initial_path || "/";
        setConnected(true);
        setStatusMessage("");
        onStatusChange(tab.id, "connected");
        onCwdChange(tab.id, startDir);
        setPathInput(startDir);
        setRefreshNonce((n) => n + 1);
      })
      .catch((err) => {
        if (cancelled) return;
        setConnected(false);
        setStatusMessage(`${protocol.toUpperCase()} connection error: ${String(err)}`);
        onStatusChange(tab.id, "disconnected");
      });

    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab.id, connectNonce]);

  // Load remote directory contents
  useEffect(() => {
    if (!connected || !isTauriRuntime()) return;
    let cancelled = false;
    const dir = tab.cwd || "/";
    setStatusMessage("Loading directory...");

    const listPromise =
      protocol === "ftp"
        ? rusttermIpc.ftpListDir(tab.id, dir)
        : rusttermIpc.sftpListDir(tab.id, dir);

    listPromise
      .then((rows) => {
        if (cancelled) return;
        setEntries(
          rows.map((r) => ({
            name: r.name,
            type: r.is_dir ? "dir" : "file",
            size: r.is_dir ? "-" : `${r.size} B`,
            perms: r.permissions,
          }))
        );
        setStatusMessage("");
      })
      .catch((err) => {
        if (cancelled) return;
        setEntries([]);
        setStatusMessage(`List error: ${String(err)}`);
      });

    return () => {
      cancelled = true;
    };
  }, [connected, tab.id, tab.cwd, protocol, refreshNonce]);

  const currentDir = tab.cwd || "/";

  const openEntry = async (entry: SftpEntry) => {
    const fullPath = joinRemote(currentDir, entry.name);
    if (entry.type === "dir") {
      onCwdChange(tab.id, fullPath);
      return;
    }
    try {
      const content =
        protocol === "ftp"
          ? await rusttermIpc.ftpReadText(tab.id, fullPath)
          : await rusttermIpc.sftpReadText(tab.id, fullPath);
      onEditRemoteFile({ ...entry, content }, currentDir, protocol, tab.id);
    } catch (e) {
      onNotify(`Read failed: ${String(e)}`);
    }
  };

  const deleteEntry = async (entry: SftpEntry) => {
    const fullPath = joinRemote(currentDir, entry.name);
    try {
      if (protocol === "ftp") {
        if (entry.type === "dir") await rusttermIpc.ftpDeleteDir(tab.id, fullPath);
        else await rusttermIpc.ftpDeleteFile(tab.id, fullPath);
      } else {
        if (entry.type === "dir") await rusttermIpc.sftpDeleteDir(tab.id, fullPath);
        else await rusttermIpc.sftpDeleteFile(tab.id, fullPath);
      }
      setRefreshNonce((n) => n + 1);
      onNotify(`Deleted ${entry.name}`);
    } catch (e) {
      onNotify(`Delete failed: ${String(e)}`);
    }
  };

  const submitInlineAction = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!inlineAction || !inlineValue.trim()) return;
    const val = inlineValue.trim();
    try {
      if (inlineAction.kind === "mkdir") {
        const target = joinRemote(currentDir, val);
        if (protocol === "ftp") await rusttermIpc.ftpMkdir(tab.id, target);
        else await rusttermIpc.sftpMkdir(tab.id, target);
        onNotify(`Created folder ${val}`);
      } else if (inlineAction.kind === "newfile") {
        const target = joinRemote(currentDir, val);
        if (protocol === "ftp") await rusttermIpc.ftpWriteText(tab.id, target, "");
        else await rusttermIpc.sftpWriteText(tab.id, target, "");
        onNotify(`Created file ${val}`);
      } else if (inlineAction.kind === "rename") {
        const oldPath = joinRemote(currentDir, inlineAction.oldName);
        const newPath = joinRemote(currentDir, val);
        if (protocol === "ftp") await rusttermIpc.ftpRename(tab.id, oldPath, newPath);
        else await rusttermIpc.sftpRename(tab.id, oldPath, newPath);
        onNotify(`Renamed ${inlineAction.oldName} → ${val}`);
      }
      setInlineAction(null);
      setInlineValue("");
      setRefreshNonce((n) => n + 1);
    } catch (err) {
      onNotify(`Action failed: ${String(err)}`);
    }
  };

  const runRawFtp = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!rawCmd.trim() || protocol !== "ftp") return;
    try {
      const res = await rusttermIpc.ftpRawCommand(tab.id, rawCmd.trim());
      setRawOutput(`${res.code} ${res.message}`);
      setRawCmd("");
    } catch (err) {
      setRawOutput(`Error: ${String(err)}`);
    }
  };

  return (
    <div className="protocol-view">
      <div className="protocol-toolbar">
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <span className={`proto-badge ${protocol}`}>{protocol.toUpperCase()}</span>
          <span className="mono" style={{ fontSize: 12, fontWeight: 600 }}>
            {tab.hostLabel}
          </span>
          <span className={`dot ${connected ? "green" : tab.status === "connecting" ? "yellow" : "red"}`} />
        </div>

        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
          <button
            className="btn btn-secondary"
            style={{ padding: "5px 9px", fontSize: 11 }}
            disabled={!connected}
            onClick={() => onCwdChange(tab.id, parentPath(currentDir))}
          >
            <ArrowUp size={12} /> Up
          </button>
          <button
            className="btn btn-secondary"
            style={{ padding: "5px 9px", fontSize: 11 }}
            disabled={!connected}
            onClick={() => setRefreshNonce((n) => n + 1)}
          >
            <RefreshCw size={12} /> Refresh
          </button>
          <button
            className="btn btn-secondary"
            style={{ padding: "5px 9px", fontSize: 11 }}
            disabled={!connected}
            onClick={() => {
              setInlineAction({ kind: "mkdir" });
              setInlineValue("");
            }}
          >
            <FolderPlus size={12} /> New Folder
          </button>
          <button
            className="btn btn-secondary"
            style={{ padding: "5px 9px", fontSize: 11 }}
            disabled={!connected}
            onClick={() => {
              setInlineAction({ kind: "newfile" });
              setInlineValue("");
            }}
          >
            <FilePlus size={12} /> New File
          </button>
          <button
            className="btn btn-secondary"
            style={{ padding: "5px 9px", fontSize: 11 }}
            onClick={() => setConnectNonce((n) => n + 1)}
          >
            <PlugZap size={12} /> Reconnect
          </button>
        </div>
      </div>

      <form
        className="protocol-path-row"
        onSubmit={(e) => {
          e.preventDefault();
          if (pathInput.trim()) onCwdChange(tab.id, pathInput.trim());
        }}
      >
        <span className="form-label" style={{ fontSize: 11, whiteSpace: "nowrap" }}>
          Remote Path
        </span>
        <input
          className="form-input mono"
          style={{ padding: "6px 10px", fontSize: 12 }}
          value={pathInput}
          onChange={(e) => setPathInput(e.target.value)}
        />
        <button type="submit" className="btn btn-secondary" style={{ padding: "6px 12px", fontSize: 11 }} disabled={!connected}>
          Go
        </button>
      </form>

      {inlineAction && (
        <form className="protocol-inline-bar" onSubmit={submitInlineAction}>
          <span className="form-label" style={{ fontSize: 11, whiteSpace: "nowrap" }}>
            {inlineAction.kind === "mkdir"
              ? "Folder Name"
              : inlineAction.kind === "newfile"
                ? "File Name"
                : `Rename "${inlineAction.oldName}" to`}
          </span>
          <input
            className="form-input mono"
            style={{ padding: "5px 9px", fontSize: 12 }}
            value={inlineValue}
            onChange={(e) => setInlineValue(e.target.value)}
            autoFocus
            required
          />
          <button type="submit" className="btn btn-primary" style={{ padding: "5px 12px", fontSize: 11 }}>
            Apply
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            style={{ padding: "5px 10px", fontSize: 11 }}
            onClick={() => setInlineAction(null)}
          >
            Cancel
          </button>
        </form>
      )}

      <div className="file-browser-table-wrap">
        {statusMessage ? (
          <div style={{ padding: 20, fontSize: 12, color: "var(--text-secondary)" }}>
            {statusMessage}
          </div>
        ) : entries.length === 0 ? (
          <div style={{ padding: 20, fontSize: 12, color: "var(--text-muted)" }}>
            Empty directory
          </div>
        ) : (
          <table className="file-browser-table">
            <thead>
              <tr>
                <th>Name</th>
                <th style={{ width: 120 }}>Permissions</th>
                <th style={{ width: 110 }}>Size</th>
                <th style={{ width: 110, textAlign: "right" }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {entries.map((entry) => (
                <tr
                  key={entry.name}
                  className={selectedName === entry.name ? "selected" : ""}
                  onClick={() => setSelectedName(entry.name)}
                  onDoubleClick={() => openEntry(entry)}
                >
                  <td>
                    <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                      {entry.type === "dir" ? (
                        <FolderIcon size={14} color="#f59e0b" />
                      ) : (
                        <FileCode2 size={14} color="#38bdf8" />
                      )}
                      <span>{entry.name}</span>
                    </span>
                  </td>
                  <td className="mono" style={{ color: "var(--text-muted)" }}>
                    {entry.perms}
                  </td>
                  <td className="mono" style={{ color: "var(--text-secondary)" }}>
                    {entry.size}
                  </td>
                  <td style={{ textAlign: "right" }}>
                    <div style={{ display: "inline-flex", gap: 4 }}>
                      {entry.type === "file" && (
                        <button
                          className="session-action-btn"
                          title="Edit file"
                          onClick={(e) => {
                            e.stopPropagation();
                            openEntry(entry);
                          }}
                        >
                          <FileCode2 size={12} />
                        </button>
                      )}
                      <button
                        className="session-action-btn"
                        title="Rename"
                        onClick={(e) => {
                          e.stopPropagation();
                          setInlineAction({ kind: "rename", oldName: entry.name });
                          setInlineValue(entry.name);
                        }}
                      >
                        <Pencil size={12} />
                      </button>
                      <button
                        className="session-action-btn danger"
                        title="Delete"
                        onClick={(e) => {
                          e.stopPropagation();
                          deleteEntry(entry);
                        }}
                      >
                        <Trash2 size={12} />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {protocol === "ftp" && (
        <div className="ftp-raw-bar">
          <form onSubmit={runRawFtp} style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <span className="form-label" style={{ fontSize: 11, whiteSpace: "nowrap" }}>
              FTP Command
            </span>
            <input
              className="form-input mono"
              style={{ padding: "5px 9px", fontSize: 11 }}
              value={rawCmd}
              onChange={(e) => setRawCmd(e.target.value)}
              disabled={!connected}
            />
            <button
              type="submit"
              className="btn btn-secondary"
              style={{ padding: "5px 10px", fontSize: 11 }}
              disabled={!connected}
            >
              <Send size={11} /> Send
            </button>
          </form>
          {rawOutput && (
            <div className="mono" style={{ fontSize: 11, color: "var(--status-cyan)", marginTop: 6, whiteSpace: "pre-wrap" }}>
              {rawOutput}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
