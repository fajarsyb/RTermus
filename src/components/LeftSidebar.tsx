import { useEffect, useRef, useState } from "react";
import {
  ArrowUp,
  ChevronDown,
  ChevronRight,
  Copy,
  FileCode2,
  Folder as FolderIcon,
  FolderPlus,
  GripVertical,
  KeyRound,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  Search,
  Trash2,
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
import { isTauriRuntime, rusttermIpc, type GeneratedKeyPairDto } from "../lib/ipc";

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
  onEditSession: (session: SessionConfig) => void;
  onCloneSession: (session: SessionConfig) => void;
  onDeleteSession: (id: string) => void;
  onCreateFolder: (name: string) => void;
  onDeleteFolder: (id: string) => void;
  onMoveSessionToFolder: (sessionId: string, folderId: string | null) => void;
  onNewSession: () => void;
  onToggleFollowFolder: () => void;
  onEditRemoteFile: (entry: SftpEntry, path: string) => void;
  onSftpAction: (msg: string) => void;
  onChangeSftpPath: (newPath: string) => void;
  onCreateTunnel: (tunnel: Omit<TunnelRule, "id" | "active">) => void;
  onDeleteTunnel: (id: string) => void;
  onToggleTunnel: (id: string) => void;
  onCreateSnippet: (snippet: Omit<CommandSnippet, "id">) => void;
  onDeleteSnippet: (id: string) => void;
  onRunSnippet: (cmd: string) => void;
  onToggleDaemon: (id: string) => void;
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
  onEditSession,
  onCloneSession,
  onDeleteSession,
  onCreateFolder,
  onDeleteFolder,
  onMoveSessionToFolder,
  onNewSession,
  onToggleFollowFolder,
  onEditRemoteFile,
  onSftpAction,
  onChangeSftpPath,
  onCreateTunnel,
  onDeleteTunnel,
  onToggleTunnel,
  onCreateSnippet,
  onDeleteSnippet,
  onRunSnippet,
  onToggleDaemon,
  onCopyText,
}: LeftSidebarProps) {
  const [query, setQuery] = useState("");
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({});
  const [selectedFile, setSelectedFile] = useState<string>("");
  const [newFolderName, setNewFolderName] = useState("");
  const [showFolderInput, setShowFolderInput] = useState(false);

  // SFTP live state
  const [sftpEntries, setSftpEntries] = useState<SftpEntry[]>([]);
  const [sftpStatus, setSftpStatus] = useState<string | null>(null);
  const [sftpNonce, setSftpNonce] = useState(0);

  // New Tunnel inline form
  const [showTunnelForm, setShowTunnelForm] = useState(false);
  const [tunnelName, setTunnelName] = useState("");
  const [tunnelMode, setTunnelMode] = useState<"L" | "R" | "D">("L");
  const [tunnelLocal, setTunnelLocal] = useState("");
  const [tunnelRemote, setTunnelRemote] = useState("");

  // New Snippet inline form
  const [showSnippetForm, setShowSnippetForm] = useState(false);
  const [snipName, setSnipName] = useState("");
  const [snipCategory, setSnipCategory] = useState("");
  const [snipCommand, setSnipCommand] = useState("");

  // Pointer-based drag-and-drop state (works identically on macOS WKWebView, Windows WebView2 & Linux WebKitGTK)
  const [draggingSession, setDraggingSession] = useState<SessionConfig | null>(null);
  const [dragPos, setDragPos] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [dropTargetFolderId, setDropTargetFolderId] = useState<string | null>(null);
  const pointerDragRef = useRef<{
    session: SessionConfig;
    startX: number;
    startY: number;
    active: boolean;
  } | null>(null);
  const suppressClickRef = useRef(false);

  useEffect(() => {
    const handlePointerMove = (e: PointerEvent) => {
      const st = pointerDragRef.current;
      if (!st) return;
      const dx = e.clientX - st.startX;
      const dy = e.clientY - st.startY;
      if (!st.active && Math.hypot(dx, dy) > 6) {
        st.active = true;
        suppressClickRef.current = true;
        setDraggingSession(st.session);
      }
      if (st.active) {
        setDragPos({ x: e.clientX, y: e.clientY });
        const els = document.elementsFromPoint(e.clientX, e.clientY);
        const dropEl = els.find((el) => el.hasAttribute("data-drop-folder-id"));
        const target = dropEl?.getAttribute("data-drop-folder-id") ?? null;
        setDropTargetFolderId(target);
      }
    };

    const handlePointerUp = (e: PointerEvent) => {
      const st = pointerDragRef.current;
      if (!st) return;
      pointerDragRef.current = null;
      if (st.active) {
        const els = document.elementsFromPoint(e.clientX, e.clientY);
        const dropEl = els.find((el) => el.hasAttribute("data-drop-folder-id"));
        const target = dropEl?.getAttribute("data-drop-folder-id") ?? null;
        if (target) {
          const nextFolderId = target === "__ROOT__" ? null : target;
          if ((st.session.folderId ?? null) !== nextFolderId) {
            onMoveSessionToFolder(st.session.id, nextFolderId);
          }
        }
        window.setTimeout(() => {
          suppressClickRef.current = false;
        }, 50);
      }
      setDraggingSession(null);
      setDropTargetFolderId(null);
    };

    window.addEventListener("pointermove", handlePointerMove);
    window.addEventListener("pointerup", handlePointerUp);
    return () => {
      window.removeEventListener("pointermove", handlePointerMove);
      window.removeEventListener("pointerup", handlePointerUp);
    };
  }, [onMoveSessionToFolder]);

  // Sidebar KeyGen live state
  const [keyAlgo, setKeyAlgo] = useState<"ed25519" | "rsa4096">("ed25519");
  const [generatedKey, setGeneratedKey] = useState<GeneratedKeyPairDto | null>(null);
  const [generatingKey, setGeneratingKey] = useState(false);

  useEffect(() => {
    if (mode !== "sftp") return;
    if (!isTauriRuntime()) {
      setSftpEntries([]);
      setSftpStatus("Native Tauri runtime required for SFTP.");
      return;
    }
    if (!activeTab || (activeTab.protocol !== "ssh" && activeTab.protocol !== "sftp")) {
      setSftpEntries([]);
      setSftpStatus("Open or select an active SSH or SFTP session tab to browse remote files.");
      return;
    }

    let cancelled = false;
    const dir = activeTab.cwd || ".";
    setSftpStatus("Loading remote directory...");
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
        setSftpEntries(mapped);
        setSftpStatus(null);
      })
      .catch((err) => {
        if (cancelled) return;
        setSftpEntries([]);
        const msg = String(err);
        if (msg.includes("ResourceShortage") || msg.includes("subsystem")) {
          setSftpStatus("Remote host does not support SFTP subsystem (typical on network switches/routers).");
        } else {
          setSftpStatus(`SFTP unavailable: ${msg}`);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [mode, activeTab?.id, activeTab?.cwd, activeTab?.protocol, sftpNonce]);

  const renderSessionRow = (sess: SessionConfig) => {
    const isActive = activeTab?.sessionId === sess.id;
    const isDragging = draggingSession?.id === sess.id;
    const defaultPortMap: Partial<Record<SessionConfig["protocol"], number>> = {
      ssh: 22,
      sftp: 22,
      ftp: 21,
      telnet: 23,
      rsh: 514,
      rdp: 3389,
      vnc: 5900,
      xdmcp: 177,
    };
    const sub =
      sess.protocol === "local"
        ? "Local Shell"
        : sess.protocol === "serial"
          ? `${sess.serialDevice ?? ""} (${sess.baudRate ?? 9600})`
          : sess.protocol === "xdmcp" && sess.xdmcpMode === "broadcast"
            ? `Broadcast :${sess.port ?? 177}`
            : `${sess.username ? `${sess.username}@` : ""}${sess.host ?? ""}:${sess.port ?? defaultPortMap[sess.protocol] ?? ""}`;
    return (
      <div
        key={sess.id}
        className={`session-item ${isActive ? "active" : ""} ${isDragging ? "dragging" : ""}`}
        style={{ cursor: draggingSession ? "grabbing" : "grab" }}
        onPointerDown={(e) => {
          if (e.button !== 0) return;
          if ((e.target as HTMLElement).closest(".session-actions")) return;
          pointerDragRef.current = {
            session: sess,
            startX: e.clientX,
            startY: e.clientY,
            active: false,
          };
        }}
        onClick={() => {
          if (suppressClickRef.current) return;
          onOpenSession(sess);
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0, flex: 1 }}>
          <GripVertical size={11} color="#5c6982" style={{ flexShrink: 0 }} />
          <span className={`dot ${isActive ? "green" : sess.protocol === "local" ? "cyan" : "muted"}`} />
          <div className="session-meta">
            <div style={{ display: "flex", alignItems: "center", gap: 5, minWidth: 0 }}>
              <span className="session-name">{sess.name}</span>
              <span className={`proto-badge ${sess.protocol}`} style={{ fontSize: 9, padding: "1px 4px" }}>
                {sess.protocol.toUpperCase()}
              </span>
            </div>
            <span className="session-host">{sub}</span>
          </div>
        </div>
        <div className="session-actions">
          <button
            className="session-action-btn"
            title="Edit host"
            onClick={(e) => {
              e.stopPropagation();
              onEditSession(sess);
            }}
          >
            <Pencil size={11} />
          </button>
          <button
            className="session-action-btn"
            title="Clone host"
            onClick={(e) => {
              e.stopPropagation();
              onCloneSession(sess);
            }}
          >
            <Copy size={11} />
          </button>
          <button
            className="session-action-btn danger"
            title="Delete host"
            onClick={(e) => {
              e.stopPropagation();
              onDeleteSession(sess.id);
            }}
          >
            <Trash2 size={11} />
          </button>
        </div>
      </div>
    );
  };

  if (mode === "sessions") {
    const q = query.trim().toLowerCase();
    const filtered = sessions.filter(
      (s) =>
        !q ||
        s.name.toLowerCase().includes(q) ||
        (s.host ?? "").toLowerCase().includes(q) ||
        s.protocol.toLowerCase().includes(q)
    );
    const folderIds = new Set(folders.map((f) => f.id));
    const unfiled = filtered.filter((s) => !s.folderId || !folderIds.has(s.folderId));

    return (
      <div className="sidebar-section">
        <div className="sidebar-header">
          <span className="sidebar-title">Saved Sessions</span>
          <div style={{ display: "flex", gap: 4 }}>
            <button
              className="sftp-tool-btn"
              style={{ flex: "none", padding: "4px 6px" }}
              title="New Folder"
              onClick={() => setShowFolderInput((v) => !v)}
            >
              <FolderPlus size={12} />
            </button>
            <button className="sftp-tool-btn" style={{ flex: "none", padding: "4px 8px" }} onClick={onNewSession}>
              <Plus size={12} /> New
            </button>
          </div>
        </div>

        {showFolderInput && (
          <form
            style={{ display: "flex", gap: 4 }}
            onSubmit={(e) => {
              e.preventDefault();
              if (!newFolderName.trim()) return;
              onCreateFolder(newFolderName.trim());
              setNewFolderName("");
              setShowFolderInput(false);
            }}
          >
            <input
              className="form-input"
              style={{ padding: "5px 8px", fontSize: 11 }}
              value={newFolderName}
              onChange={(e) => setNewFolderName(e.target.value)}
              autoFocus
            />
            <button type="submit" className="btn btn-primary" style={{ padding: "4px 8px", fontSize: 11 }}>
              Add
            </button>
          </form>
        )}

        <div className="search-input-wrap">
          <Search size={13} color="#5c6982" />
          <input
            className="search-input"
            aria-label="Search sessions"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>

        <div className="sidebar-scroll">
          {folders.map((folder) => {
            const items = filtered.filter((s) => s.folderId === folder.id);
            if (items.length === 0 && q) return null;
            const isClosed = !!collapsed[folder.id];
            const isDropHover = dropTargetFolderId === folder.id;
            return (
              <div
                key={folder.id}
                data-drop-folder-id={folder.id}
                className={`folder-group ${isDropHover ? "drop-hover" : ""}`}
              >
                <div className="folder-row">
                  <button
                    style={{ display: "inline-flex", alignItems: "center", gap: 5, flex: 1, minWidth: 0, textAlign: "left" }}
                    onClick={() => setCollapsed((prev) => ({ ...prev, [folder.id]: !prev[folder.id] }))}
                  >
                    {isClosed ? <ChevronRight size={12} /> : <ChevronDown size={12} />}
                    <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {folder.name}
                    </span>
                  </button>
                  <div style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                    <span className="mono" style={{ fontSize: 10, color: "var(--text-muted)" }}>
                      {items.length}
                    </span>
                    <button
                      className="session-action-btn danger folder-delete-btn"
                      title="Delete group"
                      onClick={(e) => {
                        e.stopPropagation();
                        onDeleteFolder(folder.id);
                      }}
                    >
                      <Trash2 size={11} />
                    </button>
                  </div>
                </div>
                {!isClosed &&
                  (items.length > 0 ? (
                    items.map(renderSessionRow)
                  ) : (
                    <div style={{ padding: "4px 10px 6px", fontSize: 10, color: "var(--text-muted)" }}>
                      Drop host here
                    </div>
                  ))}
              </div>
            );
          })}

          {(unfiled.length > 0 || draggingSession?.folderId) && (
            <div
              data-drop-folder-id="__ROOT__"
              className={`folder-group ${dropTargetFolderId === "__ROOT__" ? "drop-hover" : ""}`}
            >
              {folders.length > 0 && (
                <div className="folder-row" style={{ cursor: "default" }}>
                  <span>Ungrouped</span>
                  <span className="mono" style={{ fontSize: 10, color: "var(--text-muted)" }}>
                    {unfiled.length}
                  </span>
                </div>
              )}
              {unfiled.map(renderSessionRow)}
              {unfiled.length === 0 && draggingSession?.folderId && (
                <div style={{ padding: "4px 10px 6px", fontSize: 10, color: "var(--text-muted)" }}>
                  Drop here to ungroup
                </div>
              )}
            </div>
          )}

          {sessions.length === 0 && folders.length === 0 && (
            <div style={{ padding: "14px 8px", fontSize: 11, color: "var(--text-muted)", lineHeight: 1.5 }}>
              Click <strong>+ Folder</strong> to create a group or <strong>+ New</strong> to save a host. Drag any host with your mouse into a group.
            </div>
          )}
        </div>

        {draggingSession && (
          <div className="drag-ghost" style={{ left: dragPos.x, top: dragPos.y }}>
            <GripVertical size={11} color="#f97316" />
            <span>{draggingSession.name}</span>
          </div>
        )}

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
    const currentPath = activeTab?.cwd || ".";

    const parentPath = (p: string) => {
      if (p === "." || p === "/") return "/";
      const cleaned = p.replace(/\/+$/, "");
      const idx = cleaned.lastIndexOf("/");
      if (idx <= 0) return "/";
      return cleaned.slice(0, idx);
    };

    return (
      <div className="sidebar-section">
        <div className="sidebar-header">
          <span className="sidebar-title">
            <span className={`dot ${(activeTab?.protocol === "ssh" || activeTab?.protocol === "sftp") && !sftpStatus ? "green" : "muted"}`} />
            SFTP · {activeTab ? activeTab.title.replace(/\s*\(.*\)$/, "") : "No SSH"}
          </span>
        </div>

        <div className="sftp-toolbar">
          <button
            className="sftp-tool-btn"
            onClick={() => onChangeSftpPath(parentPath(currentPath))}
            title="Parent directory"
          >
            <ArrowUp size={11} /> Up
          </button>
          <button
            className="sftp-tool-btn"
            onClick={async () => {
              if (!activeTab || (activeTab.protocol !== "ssh" && activeTab.protocol !== "sftp")) return;
              const target = `${currentPath.replace(/\/$/, "")}/new_folder_${Date.now() % 1000}`;
              try {
                await rusttermIpc.sftpMkdir(activeTab.id, target);
                setSftpNonce((n) => n + 1);
                onSftpAction(`Created ${target}`);
              } catch (e) {
                onSftpAction(`mkdir failed: ${String(e)}`);
              }
            }}
            title="Create directory"
          >
            <FolderPlus size={11} /> Mkdir
          </button>
          <button
            className="sftp-tool-btn"
            onClick={() => setSftpNonce((n) => n + 1)}
            title="Refresh"
          >
            <RefreshCw size={11} /> Refresh
          </button>
        </div>

        <div className="sftp-path-bar" title={currentPath}>
          {currentPath}
        </div>

        <div className="sidebar-scroll">
          {sftpStatus ? (
            <div style={{ padding: "12px 8px", fontSize: 11, color: "var(--text-muted)", lineHeight: 1.5 }}>
              {sftpStatus}
            </div>
          ) : (
            sftpEntries.map((entry) => (
              <button
                key={entry.name}
                className={`sftp-file-row ${selectedFile === entry.name ? "selected" : ""}`}
                onClick={() => setSelectedFile(entry.name)}
                onDoubleClick={async () => {
                  if (entry.type === "dir") {
                    const next =
                      entry.name === ".."
                        ? parentPath(currentPath)
                        : currentPath === "."
                          ? entry.name
                          : `${currentPath.replace(/\/$/, "")}/${entry.name}`;
                    onChangeSftpPath(next);
                  } else if (activeTab?.protocol === "ssh" || activeTab?.protocol === "sftp") {
                    try {
                      const fullPath =
                        currentPath === "."
                          ? entry.name
                          : `${currentPath.replace(/\/$/, "")}/${entry.name}`;
                      const content = await rusttermIpc.sftpReadText(activeTab.id, fullPath);
                      onEditRemoteFile({ ...entry, content }, currentPath);
                    } catch (e) {
                      onSftpAction(`Read error: ${String(e)}`);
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
            ))
          )}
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
          <button
            className="sftp-tool-btn"
            style={{ flex: "none", padding: "4px 8px" }}
            onClick={() => setShowTunnelForm((v) => !v)}
          >
            <Plus size={12} /> New
          </button>
        </div>

        {showTunnelForm && (
          <form
            className="sidebar-footer-card"
            style={{ gap: 6 }}
            onSubmit={(e) => {
              e.preventDefault();
              if (!tunnelName.trim() || !tunnelLocal.trim()) return;
              onCreateTunnel({
                name: tunnelName.trim(),
                mode: tunnelMode,
                localBind: tunnelLocal.trim(),
                remoteTarget: tunnelMode === "D" ? "SOCKS5" : tunnelRemote.trim(),
              });
              setTunnelName("");
              setShowTunnelForm(false);
            }}
          >
            <input
              className="form-input"
              style={{ padding: "5px 8px", fontSize: 11 }}
              aria-label="Tunnel name"
              value={tunnelName}
              onChange={(e) => setTunnelName(e.target.value)}
              required
            />
            <select
              className="form-select"
              style={{ padding: "5px 8px", fontSize: 11 }}
              value={tunnelMode}
              onChange={(e) => setTunnelMode(e.target.value as "L" | "R" | "D")}
            >
              <option value="L">Local Forward (-L)</option>
              <option value="R">Remote Forward (-R)</option>
              <option value="D">Dynamic SOCKS5 (-D)</option>
            </select>
            <input
              className="form-input mono"
              style={{ padding: "5px 8px", fontSize: 11 }}
              aria-label="Local bind"
              value={tunnelLocal}
              onChange={(e) => setTunnelLocal(e.target.value)}
              required
            />
            {tunnelMode !== "D" && (
              <input
                className="form-input mono"
                style={{ padding: "5px 8px", fontSize: 11 }}
                aria-label="Remote target"
                value={tunnelRemote}
                onChange={(e) => setTunnelRemote(e.target.value)}
                required
              />
            )}
            <button type="submit" className="btn btn-primary" style={{ padding: "5px 8px", fontSize: 11 }}>
              Save Tunnel
            </button>
          </form>
        )}

        <div className="sidebar-scroll">
          {tunnels.length === 0 ? (
            <div style={{ padding: "14px 8px", fontSize: 11, color: "var(--text-muted)", lineHeight: 1.5 }}>
              No saved SSH tunnels. Click <strong>+ New</strong> to configure Local (-L), Remote (-R), or SOCKS5 (-D) forwarding.
            </div>
          ) : (
            tunnels.map((t) => (
              <div key={t.id} className="sidebar-footer-card" style={{ gap: 6 }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <span style={{ fontSize: 12, fontWeight: 600 }}>{t.name}</span>
                  <div style={{ display: "flex", alignItems: "center", gap: 4 }}>
                    <span className="proto-badge ssh">-{t.mode}</span>
                    <button className="tab-close" onClick={() => onDeleteTunnel(t.id)} title="Delete tunnel">
                      <Trash2 size={11} />
                    </button>
                  </div>
                </div>
                <div className="mono" style={{ fontSize: 10, color: "var(--status-cyan)" }}>
                  {t.localBind} → {t.remoteTarget}
                </div>
                <div style={{ display: "flex", justifyContent: "flex-end", marginTop: 2 }}>
                  <button
                    className={`btn ${t.active ? "btn-danger" : "btn-primary"}`}
                    style={{ padding: "4px 10px", fontSize: 10 }}
                    onClick={() => onToggleTunnel(t.id)}
                  >
                    {t.active ? "Stop" : "Start"}
                  </button>
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    );
  }

  if (mode === "macros") {
    return (
      <div className="sidebar-section">
        <div className="sidebar-header">
          <span className="sidebar-title">Macros &amp; Snippets</span>
          <button
            className="sftp-tool-btn"
            style={{ flex: "none", padding: "4px 8px" }}
            onClick={() => setShowSnippetForm((v) => !v)}
          >
            <Plus size={12} /> New
          </button>
        </div>

        {showSnippetForm && (
          <form
            className="sidebar-footer-card"
            style={{ gap: 6 }}
            onSubmit={(e) => {
              e.preventDefault();
              if (!snipName.trim() || !snipCommand.trim()) return;
              onCreateSnippet({
                name: snipName.trim(),
                category: snipCategory.trim() || "General",
                command: snipCommand.trim(),
              });
              setSnipName("");
              setSnipCommand("");
              setShowSnippetForm(false);
            }}
          >
            <input
              className="form-input"
              style={{ padding: "5px 8px", fontSize: 11 }}
              aria-label="Snippet title"
              value={snipName}
              onChange={(e) => setSnipName(e.target.value)}
              required
            />
            <input
              className="form-input"
              style={{ padding: "5px 8px", fontSize: 11 }}
              aria-label="Category"
              value={snipCategory}
              onChange={(e) => setSnipCategory(e.target.value)}
            />
            <input
              className="form-input mono"
              style={{ padding: "5px 8px", fontSize: 11 }}
              aria-label="Command"
              value={snipCommand}
              onChange={(e) => setSnipCommand(e.target.value)}
              required
            />
            <button type="submit" className="btn btn-primary" style={{ padding: "5px 8px", fontSize: 11 }}>
              Save Snippet
            </button>
          </form>
        )}

        <div className="sidebar-scroll">
          {snippets.length === 0 ? (
            <div style={{ padding: "14px 8px", fontSize: 11, color: "var(--text-muted)", lineHeight: 1.5 }}>
              No saved snippets yet. Click <strong>+ New</strong> to save reusable commands.
            </div>
          ) : (
            snippets.map((sn) => (
              <div key={sn.id} className="sidebar-footer-card" style={{ gap: 5 }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <span style={{ fontSize: 12, fontWeight: 600 }}>{sn.name}</span>
                  <div style={{ display: "flex", alignItems: "center", gap: 4 }}>
                    <span className="proto-badge local">{sn.category}</span>
                    <button className="tab-close" onClick={() => onDeleteSnippet(sn.id)} title="Delete snippet">
                      <Trash2 size={11} />
                    </button>
                  </div>
                </div>
                <code className="mono" style={{ fontSize: 10, color: "var(--status-cyan)", wordBreak: "break-all" }}>
                  {sn.command}
                </code>
                <button
                  className="btn btn-secondary"
                  style={{ padding: "4px 8px", fontSize: 10, marginTop: 2 }}
                  onClick={() => onRunSnippet(sn.command)}
                >
                  <Play size={10} /> Run in Terminal
                </button>
              </div>
            ))
          )}
        </div>
      </div>
    );
  }

  if (mode === "servers") {
    return (
      <div className="sidebar-section">
        <div className="sidebar-header">
          <span className="sidebar-title">Built-in Servers</span>
        </div>
        <div className="sidebar-scroll">
          {daemons.map((d) => (
            <div key={d.id} className="sidebar-footer-card" style={{ gap: 6 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <span style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 12, fontWeight: 600 }}>
                  <span className={`dot ${d.running ? "green" : "muted"}`} />
                  {d.name}
                </span>
                <span className="mono" style={{ fontSize: 10, color: "var(--text-muted)" }}>
                  {d.protocol} :{d.port}
                </span>
              </div>
              <div className="mono" style={{ fontSize: 10, color: "var(--text-muted)" }}>
                Root: {d.rootDir}
              </div>
              <div
                className="mono"
                style={{
                  fontSize: 10,
                  color: "var(--text-secondary)",
                  background: "var(--bg-terminal)",
                  padding: 6,
                  borderRadius: 4,
                  maxHeight: 68,
                  overflowY: "auto",
                }}
              >
                {d.logs.length === 0 ? (
                  <span style={{ color: "var(--text-muted)" }}>Stopped · no events yet</span>
                ) : (
                  d.logs.slice(-4).map((l, i) => <div key={i}>{l}</div>)
                )}
              </div>
              <button
                className={`btn ${d.running ? "btn-danger" : "btn-primary"}`}
                style={{ padding: "4px 10px", fontSize: 10 }}
                onClick={() => onToggleDaemon(d.id)}
              >
                {d.running ? "Stop Daemon" : "Start Daemon"}
              </button>
            </div>
          ))}
        </div>
      </div>
    );
  }

  // Tools: Real Pure-Rust SSH KeyGen
  return (
    <div className="sidebar-section">
      <div className="sidebar-header">
        <span className="sidebar-title">
          <KeyRound size={13} color="#f97316" /> SSH KeyGen
        </span>
      </div>
      <div className="sidebar-scroll" style={{ gap: 10 }}>
        <div className="sidebar-footer-card" style={{ gap: 8 }}>
          <span style={{ fontSize: 12, fontWeight: 600 }}>Generate Real SSH Keypair</span>
          <div style={{ display: "flex", gap: 6 }}>
            <button
              className={`btn ${keyAlgo === "ed25519" ? "btn-primary" : "btn-secondary"}`}
              style={{ flex: 1, padding: "6px 8px", fontSize: 11 }}
              disabled={generatingKey}
              onClick={async () => {
                setKeyAlgo("ed25519");
                setGeneratingKey(true);
                try {
                  const kp = await rusttermIpc.generateSshKey("ed25519", "user@rustterm");
                  setGeneratedKey(kp);
                } finally {
                  setGeneratingKey(false);
                }
              }}
            >
              Ed25519
            </button>
            <button
              className={`btn ${keyAlgo === "rsa4096" ? "btn-primary" : "btn-secondary"}`}
              style={{ flex: 1, padding: "6px 8px", fontSize: 11 }}
              disabled={generatingKey}
              onClick={async () => {
                setKeyAlgo("rsa4096");
                setGeneratingKey(true);
                try {
                  const kp = await rusttermIpc.generateSshKey("rsa4096", "user@rustterm");
                  setGeneratedKey(kp);
                } finally {
                  setGeneratingKey(false);
                }
              }}
            >
              RSA 4096
            </button>
          </div>
          {generatedKey ? (
            <>
              <div className="mono" style={{ fontSize: 10, color: "var(--status-green)" }}>
                {generatedKey.fingerprint_sha256}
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
                {generatedKey.public_key_openssh}
              </div>
              <button
                className="btn btn-secondary"
                style={{ padding: "6px 10px", fontSize: 11 }}
                onClick={() => onCopyText("Public key", generatedKey.public_key_openssh)}
              >
                <Copy size={12} /> Copy Public Key
              </button>
            </>
          ) : (
            <div style={{ fontSize: 11, color: "var(--text-muted)" }}>
              Click <strong>Ed25519</strong> or <strong>RSA 4096</strong> to generate a new OpenSSH keypair.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
