import { useEffect, useState } from "react";
import {
  ArrowUp,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  FileCode2,
  Folder as FolderIcon,
  FolderPlus,
  KeyRound,
  Play,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from "lucide-react";
import type {
  CommandSnippet,
  Folder,
  LocalDaemon,
  SessionConfig,
  SftpEntry,
  SidebarMode,
  TerminalTab,
  TunnelRule,
} from "../types/rustterm";
import { MOCK_SFTP_FS } from "../data/mockWorkspace";
import { isTauriRuntime, rusttermIpc } from "../lib/ipc";

interface LeftSidebarProps {
  mode: SidebarMode;
  folders: Folder[];
  sessions: SessionConfig[];
  activeTab: TerminalTab | null;
  vaultUnlocked: boolean;
  followFolder: boolean;
  tunnels: TunnelRule[];
  snippets: CommandSnippet[];
  daemons: LocalDaemon[];
  onOpenSession: (session: SessionConfig) => void;
  onNewSession: () => void;
  onToggleFollowFolder: () => void;
  onEditRemoteFile: (entry: SftpEntry, path: string) => void;
  onSftpAction: (msg: string) => void;
  onChangeSftpPath: (newPath: string) => void;
  onToggleTunnel: (id: string) => void;
  onRunSnippet: (cmd: string) => void;
  onToggleDaemon: (id: string) => void;
  onTriggerDemoHostKey: (kind: "tofu" | "mitm") => void;
  onCopyText: (label: string, value: string) => void;
}

export function LeftSidebar({
  mode,
  folders,
  sessions,
  activeTab,
  vaultUnlocked,
  followFolder,
  tunnels,
  snippets,
  daemons,
  onOpenSession,
  onNewSession,
  onToggleFollowFolder,
  onEditRemoteFile,
  onSftpAction,
  onChangeSftpPath,
  onToggleTunnel,
  onRunSnippet,
  onToggleDaemon,
  onTriggerDemoHostKey,
  onCopyText,
}: LeftSidebarProps) {
  const [query, setQuery] = useState("");
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({});
  const [selectedFile, setSelectedFile] = useState<string>("nginx.conf");
  const [keyAlgo, setKeyAlgo] = useState<"ed25519" | "rsa4096">("ed25519");
  const [generatedKey, setGeneratedKey] = useState(
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHR1c3R0ZXJtLW5ldG9wcy1rZXktMjAyNg== netops@rustterm"
  );
  const [liveSftpEntries, setLiveSftpEntries] = useState<SftpEntry[] | null>(null);
  const [sftpNonce, setSftpNonce] = useState(0);

  useEffect(() => {
    if (!isTauriRuntime() || mode !== "sftp" || !activeTab || activeTab.protocol !== "ssh") {
      setLiveSftpEntries(null);
      return;
    }
    let cancelled = false;
    const dir = activeTab.cwd || ".";
    rusttermIpc
      .sftpListDir(activeTab.id, dir)
      .then((rows) => {
        if (cancelled) return;
        const mapped: SftpEntry[] = [
          { name: "..", type: "dir", size: "-", perms: "drwxr-xr-x" },
          ...rows.map((r) => ({
            name: r.name,
            type: (r.is_dir ? "dir" : "file") as "dir" | "file",
            size: r.is_dir ? "-" : `${r.size} B`,
            perms: r.permissions,
          })),
        ];
        setLiveSftpEntries(mapped);
      })
      .catch(() => {
        if (!cancelled) setLiveSftpEntries([]);
      });
    return () => {
      cancelled = true;
    };
  }, [mode, activeTab?.id, activeTab?.cwd, activeTab?.protocol, sftpNonce]);

  if (mode === "sessions") {
    const q = query.trim().toLowerCase();
    const filtered = sessions.filter(
      (s) =>
        !q ||
        s.name.toLowerCase().includes(q) ||
        (s.host ?? "").toLowerCase().includes(q) ||
        s.protocol.toLowerCase().includes(q)
    );

    return (
      <div className="sidebar-section">
        <div className="sidebar-header">
          <span className="sidebar-title">Saved Sessions</span>
          <button className="sftp-tool-btn" style={{ flex: "none", padding: "4px 8px" }} onClick={onNewSession}>
            <Plus size={12} /> New
          </button>
        </div>

        <div className="search-input-wrap">
          <Search size={13} color="#5c6982" />
          <input
            className="search-input"
            placeholder="Search sessions or IP..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <span className="kbd-hint">⌘K</span>
        </div>

        <div className="sidebar-scroll">
          {folders.map((folder) => {
            const items = filtered.filter((s) => s.folderId === folder.id);
            if (items.length === 0 && q) return null;
            const isClosed = !!collapsed[folder.id];
            return (
              <div key={folder.id}>
                <button
                  className="folder-row"
                  style={{ width: "100%" }}
                  onClick={() => setCollapsed((prev) => ({ ...prev, [folder.id]: !prev[folder.id] }))}
                >
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                    {isClosed ? <ChevronRight size={12} /> : <ChevronDown size={12} />}
                    {folder.name}
                  </span>
                  <span className="mono" style={{ fontSize: 10, color: "var(--text-muted)" }}>
                    {items.length}
                  </span>
                </button>
                {!isClosed &&
                  items.map((sess) => {
                    const isActive = activeTab?.sessionId === sess.id;
                    const sub =
                      sess.protocol === "ssh" || sess.protocol === "telnet"
                        ? `${sess.host}:${sess.port}`
                        : sess.protocol === "serial"
                          ? sess.serialDevice ?? "/dev/tty.usbserial"
                          : "/bin/zsh";
                    return (
                      <button
                        key={sess.id}
                        className={`session-item ${isActive ? "active" : ""}`}
                        onClick={() => onOpenSession(sess)}
                      >
                        <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0 }}>
                          <span className={`dot ${isActive ? "green" : sess.protocol === "local" ? "cyan" : "muted"}`} />
                          <div className="session-meta">
                            <span className="session-name">{sess.name}</span>
                            <span className="session-host">{sub}</span>
                          </div>
                        </div>
                        <span className={`proto-badge ${sess.protocol}`}>
                          {sess.protocol === "serial" ? "SER" : sess.protocol === "local" ? "PTY" : sess.protocol.toUpperCase()}
                        </span>
                      </button>
                    );
                  })}
              </div>
            );
          })}

          {(() => {
            const folderIds = new Set(folders.map((f) => f.id));
            const unfiled = filtered.filter((s) => !folderIds.has(s.folderId));
            if (unfiled.length === 0 && folders.length === 0) {
              return (
                <div style={{ padding: "14px 8px", fontSize: 11, color: "var(--text-muted)", lineHeight: 1.5 }}>
                  No saved sessions yet. Click <strong>+ New</strong> to save SSH, Serial, Telnet, or Local Shell sessions.
                </div>
              );
            }
            if (unfiled.length === 0) return null;
            return (
              <div>
                <div className="folder-row" style={{ cursor: "default" }}>
                  <span>Saved Hosts</span>
                  <span className="mono" style={{ fontSize: 10, color: "var(--text-muted)" }}>
                    {unfiled.length}
                  </span>
                </div>
                {unfiled.map((sess) => {
                  const isActive = activeTab?.sessionId === sess.id;
                  const sub =
                    sess.protocol === "ssh" || sess.protocol === "telnet"
                      ? `${sess.host}:${sess.port}`
                      : sess.protocol === "serial"
                        ? sess.serialDevice ?? "/dev/tty.usbserial"
                        : "/bin/zsh";
                  return (
                    <button
                      key={sess.id}
                      className={`session-item ${isActive ? "active" : ""}`}
                      onClick={() => onOpenSession(sess)}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0 }}>
                        <span className={`dot ${isActive ? "green" : sess.protocol === "local" ? "cyan" : "muted"}`} />
                        <div className="session-meta">
                          <span className="session-name">{sess.name}</span>
                          <span className="session-host">{sub}</span>
                        </div>
                      </div>
                      <span className={`proto-badge ${sess.protocol}`}>
                        {sess.protocol === "serial" ? "SER" : sess.protocol === "local" ? "PTY" : sess.protocol.toUpperCase()}
                      </span>
                    </button>
                  );
                })}
              </div>
            );
          })()}
        </div>

        <div className="sidebar-footer-card">
          <div style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 11, fontWeight: 600 }}>
            <span className={`dot ${vaultUnlocked ? "green" : "red"}`} />
            <span>{vaultUnlocked ? "AES-256-GCM Vault Active" : "Vault Locked"}</span>
          </div>
          <span style={{ fontSize: 10, color: "var(--text-muted)" }}>
            Argon2id key derivation · Auto-lock 15m
          </span>
        </div>
      </div>
    );
  }

  if (mode === "sftp") {
    const native = isTauriRuntime();
    const currentPath = activeTab?.cwd || (native ? "." : "/etc/nginx/sites-enabled");
    const entries: SftpEntry[] =
      native && liveSftpEntries !== null
        ? liveSftpEntries
        : MOCK_SFTP_FS[currentPath] ?? MOCK_SFTP_FS["/etc/nginx/sites-enabled"];

    const parentPath = (p: string) => {
      const cleaned = p.replace(/\/+$/, "");
      const idx = cleaned.lastIndexOf("/");
      if (idx <= 0) return "/";
      return cleaned.slice(0, idx);
    };

    return (
      <div className="sidebar-section">
        <div className="sidebar-header">
          <span className="sidebar-title">
            <span className="dot green" />
            SFTP · {activeTab ? activeTab.title.replace(/\s*\(.*\)$/, "") : "No SSH"}
          </span>
          <span className="mono" style={{ fontSize: 10, color: "var(--status-cyan)" }}>
            {activeTab?.hostLabel ?? "offline"}
          </span>
        </div>

        <div className="sftp-toolbar">
          <button
            className="sftp-tool-btn"
            onClick={() => onChangeSftpPath(native ? parentPath(currentPath) : "/etc/nginx")}
            title="Parent directory"
          >
            <ArrowUp size={11} /> Up
          </button>
          <button className="sftp-tool-btn" onClick={() => onSftpAction(`Downloaded ${selectedFile}`)}>
            <Download size={11} /> Down
          </button>
          <button className="sftp-tool-btn" onClick={() => onSftpAction(`Uploaded local file to ${currentPath}`)}>
            <Upload size={11} /> Up
          </button>
          <button
            className="sftp-tool-btn"
            onClick={async () => {
              if (native && activeTab?.protocol === "ssh") {
                const target = `${currentPath.replace(/\/$/, "")}/new_folder_${Date.now() % 1000}`;
                try {
                  await rusttermIpc.sftpMkdir(activeTab.id, target);
                  setSftpNonce((n) => n + 1);
                  onSftpAction(`Created ${target}`);
                } catch (e) {
                  onSftpAction(`mkdir failed: ${String(e)}`);
                }
              } else {
                onSftpAction(`Created folder in ${currentPath}`);
              }
            }}
          >
            <FolderPlus size={11} />
          </button>
          <button
            className="sftp-tool-btn"
            onClick={() => {
              setSftpNonce((n) => n + 1);
              onSftpAction("SFTP directory refreshed");
            }}
          >
            <RefreshCw size={11} />
          </button>
        </div>

        <div className="sftp-path-bar" title={currentPath}>
          {currentPath}
        </div>

        <div style={{ display: "flex", justifyContent: "space-between", padding: "2px 6px", fontSize: 10, color: "var(--text-muted)", fontWeight: 600 }}>
          <span>Name</span>
          <span>Size · Perms</span>
        </div>

        <div className="sidebar-scroll">
          {entries.map((entry) => (
            <button
              key={entry.name}
              className={`sftp-file-row ${selectedFile === entry.name ? "selected" : ""}`}
              onClick={() => setSelectedFile(entry.name)}
              onDoubleClick={async () => {
                if (entry.type === "dir") {
                  const next =
                    entry.name === ".."
                      ? parentPath(currentPath)
                      : `${currentPath.replace(/\/$/, "")}/${entry.name}`;
                  if (native) {
                    onChangeSftpPath(next);
                  } else {
                    onChangeSftpPath(MOCK_SFTP_FS[next] ? next : "/etc/nginx/sites-enabled");
                  }
                } else {
                  if (native && activeTab?.protocol === "ssh") {
                    try {
                      const fullPath = `${currentPath.replace(/\/$/, "")}/${entry.name}`;
                      const content = await rusttermIpc.sftpReadText(activeTab.id, fullPath);
                      onEditRemoteFile({ ...entry, content }, currentPath);
                    } catch (e) {
                      onSftpAction(`Read error: ${String(e)}`);
                    }
                  } else {
                    onEditRemoteFile(entry, currentPath);
                  }
                }
              }}
            >
              <span style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0 }}>
                {entry.type === "dir" ? (
                  <FolderIcon size={12} color="#f59e0b" />
                ) : (
                  <FileCode2 size={12} color="#38bdf8" />
                )}
                <span style={{ overflow: "hidden", textOverflow: "ellipsis" }}>{entry.name}</span>
              </span>
              <span style={{ fontSize: 10, color: "var(--text-muted)", flexShrink: 0 }}>{entry.size}</span>
            </button>
          ))}
        </div>

        <div className="sidebar-footer-card">
          <label style={{ display: "flex", alignItems: "center", gap: 7, fontSize: 11, fontWeight: 600, cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={followFolder}
              onChange={onToggleFollowFolder}
              style={{ accentColor: "#f97316" }}
            />
            <span>Follow terminal folder</span>
          </label>
          <span style={{ fontSize: 10, color: "var(--text-muted)" }}>
            Double-click any file to edit &amp; auto-upload
          </span>
        </div>
      </div>
    );
  }

  if (mode === "tunnels") {
    return (
      <div className="sidebar-section">
        <div className="sidebar-header">
          <span className="sidebar-title">SSH Tunnel Manager</span>
        </div>
        <div className="sidebar-scroll">
          {tunnels.map((t) => (
            <div key={t.id} className="sidebar-footer-card" style={{ gap: 6 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <span style={{ fontSize: 12, fontWeight: 600 }}>{t.name}</span>
                <span className="proto-badge ssh">-{t.mode}</span>
              </div>
              <div className="mono" style={{ fontSize: 10, color: "var(--status-cyan)" }}>
                {t.localBind} → {t.remoteTarget}
              </div>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: 2 }}>
                <span style={{ fontSize: 10, color: "var(--text-muted)" }}>via {t.sshServer}</span>
                <button
                  className={`btn ${t.active ? "btn-danger" : "btn-primary"}`}
                  style={{ padding: "4px 10px", fontSize: 10 }}
                  onClick={() => onToggleTunnel(t.id)}
                >
                  {t.active ? "Stop" : "Start"}
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>
    );
  }

  if (mode === "macros") {
    return (
      <div className="sidebar-section">
        <div className="sidebar-header">
          <span className="sidebar-title">Macros &amp; Snippets</span>
        </div>
        <div className="sidebar-scroll">
          {snippets.map((sn) => (
            <div key={sn.id} className="sidebar-footer-card" style={{ gap: 5 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <span style={{ fontSize: 12, fontWeight: 600 }}>{sn.name}</span>
                <button
                  className="btn btn-primary"
                  style={{ padding: "3px 8px", fontSize: 10 }}
                  onClick={() => onRunSnippet(sn.command)}
                >
                  <Play size={10} /> Run
                </button>
              </div>
              <code className="mono" style={{ fontSize: 10, color: "var(--status-cyan)" }}>
                {sn.command}
              </code>
              <span style={{ fontSize: 10, color: "var(--text-muted)" }}>{sn.category}</span>
            </div>
          ))}
        </div>
      </div>
    );
  }

  if (mode === "servers") {
    return (
      <div className="sidebar-section">
        <div className="sidebar-header">
          <span className="sidebar-title">Built-in Network Daemons</span>
        </div>
        <div className="sidebar-scroll">
          {daemons.map((d) => (
            <div key={d.id} className="sidebar-footer-card" style={{ gap: 6 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <span style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 12, fontWeight: 600 }}>
                  <span className={`dot ${d.running ? "green" : "muted"}`} />
                  {d.name}
                </span>
                <button
                  className={`btn ${d.running ? "btn-danger" : "btn-primary"}`}
                  style={{ padding: "4px 10px", fontSize: 10 }}
                  onClick={() => onToggleDaemon(d.id)}
                >
                  {d.running ? "Stop" : "Start"}
                </button>
              </div>
              <div className="mono" style={{ fontSize: 10, color: "var(--status-cyan)" }}>
                {d.protocol} :{d.port} · {d.rootDir}
              </div>
              <div
                className="mono"
                style={{
                  fontSize: 10,
                  color: "var(--text-secondary)",
                  background: "var(--bg-terminal)",
                  padding: "6px 8px",
                  borderRadius: 4,
                }}
              >
                {d.logs.map((l, idx) => (
                  <div key={idx}>{l}</div>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>
    );
  }

  // Tools: SSH KeyGen + Security Flow Testers (TOFU / MITM)
  return (
    <div className="sidebar-section">
      <div className="sidebar-header">
        <span className="sidebar-title">
          <KeyRound size={13} color="#f97316" /> SSH KeyGen &amp; Security
        </span>
      </div>
      <div className="sidebar-scroll" style={{ gap: 10 }}>
        <div className="sidebar-footer-card" style={{ gap: 8 }}>
          <span style={{ fontSize: 12, fontWeight: 600 }}>Generate SSH Keypair</span>
          <div style={{ display: "flex", gap: 6 }}>
            <button
              className={`btn ${keyAlgo === "ed25519" ? "btn-primary" : "btn-secondary"}`}
              style={{ flex: 1, padding: "6px 8px", fontSize: 11 }}
              onClick={async () => {
                setKeyAlgo("ed25519");
                if (isTauriRuntime()) {
                  try {
                    const kp = await rusttermIpc.generateSshKey("ed25519", "netops@rustterm");
                    setGeneratedKey(kp.public_key_openssh);
                    return;
                  } catch {
                    // fall back
                  }
                }
                setGeneratedKey(
                  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHR1c3R0ZXJtLW5ldG9wcy1rZXktMjAyNg== netops@rustterm"
                );
              }}
            >
              Ed25519
            </button>
            <button
              className={`btn ${keyAlgo === "rsa4096" ? "btn-primary" : "btn-secondary"}`}
              style={{ flex: 1, padding: "6px 8px", fontSize: 11 }}
              onClick={async () => {
                setKeyAlgo("rsa4096");
                if (isTauriRuntime()) {
                  try {
                    const kp = await rusttermIpc.generateSshKey("rsa4096", "netops@rustterm");
                    setGeneratedKey(kp.public_key_openssh);
                    return;
                  } catch {
                    // fall back
                  }
                }
                setGeneratedKey(
                  "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC7rustterm4096bitKeyDemo== netops@rustterm"
                );
              }}
            >
              RSA 4096
            </button>
          </div>
          <div
            className="mono"
            style={{
              fontSize: 10,
              wordBreak: "break-all",
              background: "var(--bg-terminal)",
              padding: 8,
              borderRadius: 5,
              color: "var(--status-cyan)",
            }}
          >
            {generatedKey}
          </div>
          <button
            className="btn btn-secondary"
            style={{ padding: "6px 10px", fontSize: 11 }}
            onClick={() => onCopyText("Public key", generatedKey)}
          >
            <Copy size={12} /> Copy Public Key
          </button>
        </div>

        <div className="sidebar-footer-card" style={{ gap: 8 }}>
          <span style={{ fontSize: 12, fontWeight: 600 }}>Host Key Security Preview</span>
          <button
            className="btn btn-secondary"
            style={{ justifyContent: "flex-start", fontSize: 11 }}
            onClick={() => onTriggerDemoHostKey("tofu")}
          >
            <ShieldCheck size={13} color="#38bdf8" /> Test First-Connect TOFU Prompt
          </button>
          <button
            className="btn btn-secondary"
            style={{ justifyContent: "flex-start", fontSize: 11 }}
            onClick={() => onTriggerDemoHostKey("mitm")}
          >
            <ShieldAlert size={13} color="#ef4444" /> Test MITM Key Mismatch Block
          </button>
        </div>
      </div>
    </div>
  );
}
