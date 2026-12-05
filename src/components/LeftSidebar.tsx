import { memo, useEffect, useRef, useState, type FormEvent } from "react";
import {
  ArrowUp,
  ArrowUpDown,
  ChevronDown,
  ChevronRight,
  Circle,
  Copy,
  Download,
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
  Shield,
  Square,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import type {
  CommandSnippet,
  Folder,
  LocalDaemon,
  MacroDefinition,
  MacroProgressEvent,
  SessionConfig,
  SftpEntry,
  SidebarMode,
  TerminalTab,
  TransferItem,
  TunnelRule,
} from "../types/rustterm";
import { extractMacroVariables } from "../lib/macros";
import {
  isTauriRuntime,
  rusttermIpc,
  type GeneratedKeyPairDto,
  type TransferProgressEvent,
} from "../lib/ipc";
import { isValidEntryName } from "../lib/validation";

type RemoteFileProtocol = "sftp" | "ftp";

type SidebarInlineAction =
  | null
  | { kind: "mkdir" }
  | { kind: "rename"; oldName: string }
  | { kind: "chmod"; entry: SftpEntry };

type SidebarDeleteConfirm =
  | null
  | {
      entry: SftpEntry;
      recursive: boolean;
    };

interface SidebarTransferItem extends TransferItem {
  cancellable: boolean;
}

const MAX_INLINE_UPLOAD_BYTES = 32 * 1024 * 1024;
const BASE64_CHUNK_BYTES = 8192;

const CHMOD_GROUPS = [
  {
    label: "Owner",
    bits: [
      { perm: "r", mask: 0o400 },
      { perm: "w", mask: 0o200 },
      { perm: "x", mask: 0o100 },
    ],
  },
  {
    label: "Group",
    bits: [
      { perm: "r", mask: 0o040 },
      { perm: "w", mask: 0o020 },
      { perm: "x", mask: 0o010 },
    ],
  },
  {
    label: "Other",
    bits: [
      { perm: "r", mask: 0o004 },
      { perm: "w", mask: 0o002 },
      { perm: "x", mask: 0o001 },
    ],
  },
] as const;

function isRemoteBrowseProtocol(protocol: TerminalTab["protocol"] | undefined): boolean {
  return protocol === "ssh" || protocol === "sftp" || protocol === "ftp";
}

function resolveRemoteProtocol(protocol: TerminalTab["protocol"] | undefined): RemoteFileProtocol {
  return protocol === "ftp" ? "ftp" : "sftp";
}

function parentRemotePath(p: string): string {
  if (!p || p === "." || p === "/") return "/";
  const cleaned = p.replace(/\/+$/, "");
  if (!cleaned) return "/";
  const idx = cleaned.lastIndexOf("/");
  if (idx <= 0) return "/";
  return cleaned.slice(0, idx);
}

function joinRemotePath(base: string, name: string): string {
  if (!base || base === ".") return name;
  if (base === "/") return `/${name}`;
  return `${base.replace(/\/+$/, "")}/${name}`;
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return idx === 0 ? `${Math.round(val)} B` : `${val.toFixed(val >= 100 ? 0 : 1)} ${units[idx]}`;
}

function newTransferId(): string {
  return `tx-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
}

function readFileAsArrayBuffer(file: File): Promise<ArrayBuffer> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      if (reader.result instanceof ArrayBuffer) {
        resolve(reader.result);
      } else {
        reject(new Error("Unexpected FileReader result"));
      }
    };
    reader.onerror = () => reject(reader.error ?? new Error("Failed to read file"));
    reader.readAsArrayBuffer(file);
  });
}

/** Encodes binary buffers in 8 KiB slices so uploads never exceed call-stack limits. */
function arrayBufferToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  const chunks: string[] = [];
  for (let i = 0; i < bytes.length; i += BASE64_CHUNK_BYTES) {
    const slice = bytes.subarray(i, Math.min(i + BASE64_CHUNK_BYTES, bytes.length));
    chunks.push(String.fromCharCode(...slice));
  }
  return btoa(chunks.join(""));
}

function deriveTransferStatus(ev: TransferProgressEvent): TransferItem["status"] {
  if (ev.cancelled) return "cancelled";
  if (ev.error) return "error";
  if (ev.done) return "completed";
  return "active";
}

function isCancelledMessage(err: unknown): boolean {
  return String(err).toLowerCase().includes("cancel");
}

async function deleteRemoteEntry(
  tabId: string,
  protocol: RemoteFileProtocol,
  entry: SftpEntry,
  fullPath: string,
  recursive: boolean
): Promise<void> {
  if (protocol === "ftp") {
    if (entry.type === "dir") {
      if (recursive) await rusttermIpc.ftpDeleteDirRecursive(tabId, fullPath);
      else await rusttermIpc.ftpDeleteDir(tabId, fullPath);
    } else {
      await rusttermIpc.ftpDeleteFile(tabId, fullPath);
    }
    return;
  }
  if (entry.type === "dir") {
    if (recursive) await rusttermIpc.sftpDeleteDirRecursive(tabId, fullPath);
    else await rusttermIpc.sftpDeleteDir(tabId, fullPath);
  } else {
    await rusttermIpc.sftpDeleteFile(tabId, fullPath);
  }
}

interface LeftSidebarProps {
  mode: SidebarMode;
  folders: Folder[];
  sessions: SessionConfig[];
  activeTab: TerminalTab | null;
  vaultUnlocked: boolean;
  followFolder: boolean;
  tunnels: TunnelRule[];
  snippets: CommandSnippet[];
  macros: MacroDefinition[];
  activeMacroRun: {
    runId: string;
    macroId: string;
    progressByTab: Record<string, MacroProgressEvent>;
  } | null;
  recordingMacro: {
    tabId: string;
    tabTitle: string;
    stepCount: number;
    captureDelays: boolean;
  } | null;
  daemons: LocalDaemon[];
  onOpenSession: (session: SessionConfig) => void;
  onEditSession: (session: SessionConfig) => void;
  onCloneSession: (session: SessionConfig) => void;
  onDeleteSession: (id: string) => void;
  onCreateFolder: (name: string) => void;
  onDeleteFolder: (id: string) => void;
  onMoveSessionToFolder: (sessionId: string, folderId: string | null) => void;
  onNewSession: () => void;
  onOpenExportImport: () => void;
  onToggleFollowFolder: () => void;
  onEditRemoteFile: (entry: SftpEntry, path: string) => void;
  onSftpAction: (msg: string) => void;
  onChangeSftpPath: (newPath: string) => void;
  onCreateTunnel: (tunnel: Omit<TunnelRule, "id" | "active">) => void;
  onDeleteTunnel: (id: string) => void;
  onToggleTunnel: (id: string) => void;
  onCreateSnippet: (snippet: Omit<CommandSnippet, "id">) => void;
  onUpdateSnippet: (snippet: CommandSnippet) => void;
  onDeleteSnippet: (id: string) => void;
  onRunSnippet: (cmd: string) => void;
  onNewMacro: () => void;
  onEditMacro: (macro: MacroDefinition) => void;
  onDeleteMacro: (id: string) => void;
  onRunMacro: (macro: MacroDefinition) => void;
  onCancelMacro: () => void;
  onStartRecordMacro: () => void;
  onToggleRecordDelays: () => void;
  onStopRecordMacro: (save: boolean) => void;
  onToggleDaemon: (id: string) => void;
  onCopyText: (label: string, value: string) => void;
}

function LeftSidebarImpl({
  mode,
  folders,
  sessions,
  activeTab,
  vaultUnlocked,
  followFolder,
  tunnels,
  snippets,
  macros,
  activeMacroRun,
  recordingMacro,
  daemons,
  onOpenSession,
  onEditSession,
  onCloneSession,
  onDeleteSession,
  onCreateFolder,
  onDeleteFolder,
  onMoveSessionToFolder,
  onNewSession,
  onOpenExportImport,
  onToggleFollowFolder,
  onEditRemoteFile,
  onSftpAction,
  onChangeSftpPath,
  onCreateTunnel,
  onDeleteTunnel,
  onToggleTunnel,
  onCreateSnippet,
  onUpdateSnippet,
  onDeleteSnippet,
  onRunSnippet,
  onNewMacro,
  onEditMacro,
  onDeleteMacro,
  onRunMacro,
  onCancelMacro,
  onStartRecordMacro,
  onToggleRecordDelays,
  onStopRecordMacro,
  onToggleDaemon,
  onCopyText,
}: LeftSidebarProps) {
  const [query, setQuery] = useState("");
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({});
  const [selectedFile, setSelectedFile] = useState<string>("");
  const [newFolderName, setNewFolderName] = useState("");
  const [showFolderInput, setShowFolderInput] = useState(false);

  // SFTP / FTP live state
  const [sftpEntries, setSftpEntries] = useState<SftpEntry[]>([]);
  const [sftpStatus, setSftpStatus] = useState<string | null>(null);
  const [sftpNonce, setSftpNonce] = useState(0);
  const [inlineAction, setInlineAction] = useState<SidebarInlineAction>(null);
  const [inlineValue, setInlineValue] = useState("");
  const [chmodBits, setChmodBits] = useState<number>(0o644);
  const [chmodOctal, setChmodOctal] = useState<string>("644");
  const [confirmDelete, setConfirmDelete] = useState<SidebarDeleteConfirm>(null);
  const [deleting, setDeleting] = useState(false);
  const [sidebarTransfers, setSidebarTransfers] = useState<SidebarTransferItem[]>([]);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const cancelledTransfersRef = useRef<Set<string>>(new Set());
  const transferTimersRef = useRef<Map<string, number>>(new Map());
  const mountedRef = useRef(true);
  const activeTabIdRef = useRef<string | null>(activeTab?.id ?? null);
  activeTabIdRef.current = activeTab?.id ?? null;

  // New Tunnel inline form
  const [showTunnelForm, setShowTunnelForm] = useState(false);
  const [tunnelName, setTunnelName] = useState("");
  const [tunnelMode, setTunnelMode] = useState<"L" | "R" | "D">("L");
  const [tunnelLocal, setTunnelLocal] = useState("");
  const [tunnelRemote, setTunnelRemote] = useState("");

  // Macros & Snippets UI state
  const [macroSubTab, setMacroSubTab] = useState<"macros" | "snippets">("macros");
  const [showSnippetForm, setShowSnippetForm] = useState(false);
  const [editingSnippetId, setEditingSnippetId] = useState<string | null>(null);
  const [snipName, setSnipName] = useState("");
  const [snipCategory, setSnipCategory] = useState("General");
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
  const onMoveSessionToFolderRef = useRef(onMoveSessionToFolder);
  onMoveSessionToFolderRef.current = onMoveSessionToFolder;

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
            onMoveSessionToFolderRef.current(st.session.id, nextFolderId);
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
  }, []);

  // Sidebar KeyGen live state
  const [keyAlgo, setKeyAlgo] = useState<"ed25519" | "rsa4096">("ed25519");
  const [generatedKey, setGeneratedKey] = useState<GeneratedKeyPairDto | null>(null);
  const [generatingKey, setGeneratingKey] = useState(false);

  // Clear generated SSH private key material from React state whenever Vault locks
  useEffect(() => {
    if (!vaultUnlocked) {
      setGeneratedKey(null);
    }
  }, [vaultUnlocked]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      for (const timer of transferTimersRef.current.values()) {
        window.clearTimeout(timer);
      }
      transferTimersRef.current.clear();
    };
  }, []);

  const clearTransferTimer = (transferId: string) => {
    const existing = transferTimersRef.current.get(transferId);
    if (existing !== undefined) {
      window.clearTimeout(existing);
      transferTimersRef.current.delete(transferId);
    }
  };

  const scheduleTransferDismiss = (transferId: string) => {
    clearTransferTimer(transferId);
    const timer = window.setTimeout(() => {
      transferTimersRef.current.delete(transferId);
      cancelledTransfersRef.current.delete(transferId);
      if (!mountedRef.current) return;
      setSidebarTransfers((prev) => prev.filter((item) => item.transferId !== transferId));
    }, 2500);
    transferTimersRef.current.set(transferId, timer);
  };

  useEffect(() => {
    setSelectedFile("");
    setInlineAction(null);
    setInlineValue("");
    setConfirmDelete(null);
  }, [activeTab?.id, activeTab?.cwd, activeTab?.protocol]);

  useEffect(() => {
    for (const timer of transferTimersRef.current.values()) {
      window.clearTimeout(timer);
    }
    transferTimersRef.current.clear();
    cancelledTransfersRef.current.clear();
    setSidebarTransfers([]);

    if (!isTauriRuntime() || !activeTab?.id || !isRemoteBrowseProtocol(activeTab.protocol)) {
      return;
    }

    let active = true;
    let unlisten: (() => void) | null = null;
    const targetTabId = activeTab.id;

    rusttermIpc
      .onTransferProgress((ev) => {
        if (!active || ev.tab_id !== targetTabId) return;
        const wasLocallyCancelled = cancelledTransfersRef.current.has(ev.transfer_id);
        const nextStatus: TransferItem["status"] = wasLocallyCancelled
          ? "cancelled"
          : deriveTransferStatus(ev);

        setSidebarTransfers((prev) => {
          const idx = prev.findIndex((item) => item.transferId === ev.transfer_id);
          const nextItem: SidebarTransferItem = {
            transferId: ev.transfer_id,
            tabId: ev.tab_id,
            protocol: ev.protocol,
            direction: ev.direction,
            filename: ev.filename,
            bytesTransferred: ev.bytes_transferred,
            totalBytes: ev.total_bytes,
            status: nextStatus,
            error: wasLocallyCancelled ? "Cancelled by user" : (ev.error ?? undefined),
            cancellable: nextStatus === "active",
          };
          if (idx === -1) {
            return [nextItem, ...prev];
          }
          const existing = prev[idx];
          if (existing.status !== "active" && nextStatus === "active") {
            return prev;
          }
          const copy = [...prev];
          copy[idx] = {
            ...existing,
            ...nextItem,
            filename: ev.filename || existing.filename,
          };
          return copy;
        });

        if (nextStatus !== "active") {
          scheduleTransferDismiss(ev.transfer_id);
        } else {
          clearTransferTimer(ev.transfer_id);
        }
      })
      .then((fn) => {
        if (!active) fn();
        else unlisten = fn;
      })
      .catch(() => {});

    return () => {
      active = false;
      if (unlisten) unlisten();
    };
  }, [activeTab?.id, activeTab?.protocol]);

  useEffect(() => {
    if (mode !== "sftp") return;
    if (!isTauriRuntime()) {
      setSftpEntries([]);
      setSelectedFile("");
      setConfirmDelete(null);
      setInlineAction(null);
      setSftpStatus("Native Tauri runtime required for remote file browsing.");
      return;
    }
    if (!activeTab || !isRemoteBrowseProtocol(activeTab.protocol)) {
      setSftpEntries([]);
      setSelectedFile("");
      setConfirmDelete(null);
      setInlineAction(null);
      setSftpStatus("Open or select an active SSH, SFTP, or FTP session tab to browse remote files.");
      return;
    }
    if (activeTab.status === "connecting") {
      setSftpEntries([]);
      setSelectedFile("");
      setConfirmDelete(null);
      setSftpStatus("Connecting to remote session...");
      return;
    }

    let cancelled = false;
    const remoteProtocol = resolveRemoteProtocol(activeTab.protocol);
    const dir = activeTab.cwd || (remoteProtocol === "ftp" ? "/" : ".");
    setSftpStatus("Loading remote directory...");
    const listPromise =
      remoteProtocol === "ftp"
        ? rusttermIpc.ftpListDir(activeTab.id, dir)
        : rusttermIpc.sftpListDir(activeTab.id, dir);

    listPromise
      .then((rows) => {
        if (cancelled) return;
        const filteredRows = rows.filter((r) => r.name !== "." && r.name !== "..");
        const mapped: SftpEntry[] = [
          { name: "..", type: "dir", size: "-", perms: "drwxr-xr-x" },
          ...filteredRows.map((r) => ({
            name: r.name,
            type: (r.is_dir ? "dir" : "file") as "dir" | "file",
            size: r.is_dir ? "-" : formatBytes(r.size),
            perms: r.permissions,
            mode: r.mode,
          })),
        ];
        const validNames = new Set(filteredRows.map((r) => r.name));
        setSftpEntries(mapped);
        setSelectedFile((prev) => (prev && validNames.has(prev) ? prev : ""));
        setConfirmDelete((prev) => (prev && validNames.has(prev.entry.name) ? prev : null));
        setInlineAction((prev) => {
          if (!prev) return null;
          if (prev.kind === "rename" && !validNames.has(prev.oldName)) return null;
          if (prev.kind === "chmod" && !validNames.has(prev.entry.name)) return null;
          return prev;
        });
        setSftpStatus(null);
      })
      .catch((err) => {
        if (cancelled) return;
        setSftpEntries([]);
        setSelectedFile("");
        setConfirmDelete(null);
        setInlineAction((prev) =>
          prev && (prev.kind === "rename" || prev.kind === "chmod") ? null : prev
        );
        const msg = String(err);
        if (remoteProtocol === "sftp" && (msg.includes("ResourceShortage") || msg.includes("subsystem"))) {
          setSftpStatus("Remote host does not support SFTP subsystem (typical on network switches/routers).");
        } else {
          setSftpStatus(`${remoteProtocol.toUpperCase()} unavailable: ${msg}`);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [mode, activeTab?.id, activeTab?.cwd, activeTab?.protocol, activeTab?.status, sftpNonce]);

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
              title="Export / Import Sessions"
              aria-label="Export or import session configuration"
              onClick={onOpenExportImport}
            >
              <ArrowUpDown size={12} />
            </button>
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
    const isRemoteTab = !!activeTab && isRemoteBrowseProtocol(activeTab.protocol);
    const remoteProtocol = resolveRemoteProtocol(activeTab?.protocol);
    const protocolLabel = remoteProtocol.toUpperCase();
    const currentPath = activeTab?.cwd || (remoteProtocol === "ftp" ? "/" : ".");
    const canBrowse = isTauriRuntime() && isRemoteTab && activeTab?.status !== "connecting";
    const selectedEntry =
      selectedFile && selectedFile !== ".."
        ? sftpEntries.find((entry) => entry.name === selectedFile) ?? null
        : null;

    const openEditEntry = async (entry: SftpEntry) => {
      if (!activeTab || !canBrowse || entry.type !== "file") return;
      const targetTabId = activeTab.id;
      const fullPath = joinRemotePath(currentPath, entry.name);
      try {
        const content =
          remoteProtocol === "ftp"
            ? await rusttermIpc.ftpReadText(targetTabId, fullPath)
            : await rusttermIpc.sftpReadText(targetTabId, fullPath);
        if (!mountedRef.current || activeTabIdRef.current !== targetTabId) return;
        onEditRemoteFile({ ...entry, content }, currentPath);
      } catch (e) {
        onSftpAction(`Read error: ${String(e)}`);
      }
    };

    const openEntry = async (entry: SftpEntry) => {
      if (!canBrowse) return;
      if (entry.type === "dir") {
        const next =
          entry.name === ".."
            ? parentRemotePath(currentPath)
            : joinRemotePath(currentPath, entry.name);
        onChangeSftpPath(next);
      } else {
        await openEditEntry(entry);
      }
    };

    const downloadSidebarEntry = async (entry: SftpEntry) => {
      if (!activeTab || !canBrowse || entry.type !== "file") return;
      const targetTabId = activeTab.id;
      const targetProto = remoteProtocol;
      const fullPath = joinRemotePath(currentPath, entry.name);
      const transferId = newTransferId();

      setSidebarTransfers((prev) => [
        {
          transferId,
          tabId: targetTabId,
          protocol: targetProto,
          direction: "download",
          filename: entry.name,
          bytesTransferred: 0,
          totalBytes: 0,
          status: "active",
          cancellable: true,
        },
        ...prev,
      ]);

      try {
        const res =
          targetProto === "ftp"
            ? await rusttermIpc.ftpDownloadFile(targetTabId, fullPath, undefined, transferId)
            : await rusttermIpc.sftpDownloadFile(targetTabId, fullPath, undefined, transferId);
        if (!mountedRef.current || activeTabIdRef.current !== targetTabId) return;
        if (!cancelledTransfersRef.current.has(transferId)) {
          setSidebarTransfers((prev) =>
            prev.map((item) =>
              item.transferId === transferId
                ? {
                    ...item,
                    status: "completed",
                    bytesTransferred: res.bytes_transferred,
                    totalBytes: Math.max(item.totalBytes, res.bytes_transferred),
                    cancellable: false,
                  }
                : item
            )
          );
          scheduleTransferDismiss(transferId);
          onSftpAction(`Downloaded ${entry.name} → ${res.local_path ?? "Downloads"}`);
        }
      } catch (err) {
        if (!mountedRef.current || activeTabIdRef.current !== targetTabId) return;
        const cancelled = cancelledTransfersRef.current.has(transferId) || isCancelledMessage(err);
        setSidebarTransfers((prev) =>
          prev.map((item) =>
            item.transferId === transferId
              ? {
                  ...item,
                  status: cancelled ? "cancelled" : "error",
                  error: cancelled ? "Cancelled by user" : String(err),
                  cancellable: false,
                }
              : item
          )
        );
        scheduleTransferDismiss(transferId);
        onSftpAction(
          cancelled ? `Download cancelled (${entry.name})` : `Download failed: ${String(err)}`
        );
      }
    };

    const uploadSidebarFiles = async (fileList: FileList | File[]) => {
      if (!activeTab || !canBrowse) {
        onSftpAction("Open an active SSH, SFTP, or FTP session before uploading.");
        return;
      }
      const targetTabId = activeTab.id;
      const targetProto = remoteProtocol;
      const targetDir = currentPath;
      const files = Array.from(fileList);
      if (files.length === 0) return;

      let uploadedCount = 0;
      const errors: string[] = [];

      for (const file of files) {
        if (!isValidEntryName(file.name)) {
          errors.push(`${file.name}: invalid file name`);
          continue;
        }
        if (file.size > MAX_INLINE_UPLOAD_BYTES) {
          errors.push(
            `${file.name} (${formatBytes(file.size)}) exceeds the 32 MiB sidebar upload limit`
          );
          continue;
        }
        const transferId = newTransferId();
        if (mountedRef.current && activeTabIdRef.current === targetTabId) {
          setSidebarTransfers((prev) => [
            {
              transferId,
              tabId: targetTabId,
              protocol: targetProto,
              direction: "upload",
              filename: file.name,
              bytesTransferred: 0,
              totalBytes: file.size,
              status: "active",
              cancellable: false,
            },
            ...prev,
          ]);
        }

        try {
          const buf = await readFileAsArrayBuffer(file);
          const dataB64 = arrayBufferToBase64(buf);
          const remotePath = joinRemotePath(targetDir, file.name);
          const written =
            targetProto === "ftp"
              ? await rusttermIpc.ftpUploadBytes(targetTabId, remotePath, dataB64)
              : await rusttermIpc.sftpUploadBytes(targetTabId, remotePath, dataB64);
          uploadedCount += 1;
          if (mountedRef.current && activeTabIdRef.current === targetTabId) {
            setSidebarTransfers((prev) =>
              prev.map((item) =>
                item.transferId === transferId
                  ? {
                      ...item,
                      status: "completed",
                      bytesTransferred: written,
                      totalBytes: Math.max(file.size, written),
                    }
                  : item
              )
            );
            scheduleTransferDismiss(transferId);
          }
        } catch (err) {
          errors.push(`${file.name}: ${String(err)}`);
          if (mountedRef.current && activeTabIdRef.current === targetTabId) {
            setSidebarTransfers((prev) =>
              prev.map((item) =>
                item.transferId === transferId
                  ? { ...item, status: "error", error: String(err) }
                  : item
              )
            );
            scheduleTransferDismiss(transferId);
          }
        }
      }

      if (!mountedRef.current || activeTabIdRef.current !== targetTabId) return;
      if (uploadedCount > 0) {
        setSftpNonce((n) => n + 1);
      }
      if (errors.length > 0 && uploadedCount === 0) {
        onSftpAction(errors[0]);
      } else if (errors.length > 0) {
        onSftpAction(`Uploaded ${uploadedCount} file(s); ${errors.length} failed (${errors[0]})`);
      } else if (uploadedCount > 0) {
        onSftpAction(
          uploadedCount === 1 ? `Uploaded ${files[0].name}` : `Uploaded ${uploadedCount} files`
        );
      }
    };

    const cancelSidebarTransfer = async (transferId: string) => {
      cancelledTransfersRef.current.add(transferId);
      setSidebarTransfers((prev) =>
        prev.map((item) =>
          item.transferId === transferId
            ? {
                ...item,
                status: "cancelled",
                error: "Cancelled by user",
                cancellable: false,
              }
            : item
        )
      );
      scheduleTransferDismiss(transferId);
      if (!isTauriRuntime()) return;
      try {
        await rusttermIpc.cancelFileTransfer(transferId);
      } catch {
        // Transfer may have already completed on backend.
      }
    };

    const openChmodAction = (entry: SftpEntry) => {
      const modeBits = entry.mode != null ? entry.mode & 0o777 : 0o644;
      setConfirmDelete(null);
      setInlineAction({ kind: "chmod", entry });
      setChmodBits(modeBits);
      setChmodOctal(modeBits.toString(8).padStart(3, "0"));
    };

    const openRenameAction = (entry: SftpEntry) => {
      setConfirmDelete(null);
      setInlineAction({ kind: "rename", oldName: entry.name });
      setInlineValue(entry.name);
    };

    const openDeleteConfirm = (entry: SftpEntry) => {
      setInlineAction(null);
      setConfirmDelete({ entry, recursive: false });
    };

    const toggleChmodBit = (mask: number) => {
      const next = chmodBits ^ mask;
      setChmodBits(next);
      setChmodOctal(next.toString(8).padStart(3, "0"));
    };

    const handleChmodOctalChange = (raw: string) => {
      const cleaned = raw.replace(/[^0-7]/g, "").slice(0, 4);
      setChmodOctal(cleaned);
      if (/^0?[0-7]{3}$/.test(cleaned)) {
        setChmodBits(parseInt(cleaned, 8) & 0o777);
      }
    };

    const submitSidebarInlineAction = async (e: FormEvent) => {
      e.preventDefault();
      if (!activeTab || !canBrowse || !inlineAction) return;
      const targetTabId = activeTab.id;
      const targetProto = remoteProtocol;

      if (inlineAction.kind === "chmod") {
        const trimmed = chmodOctal.trim();
        if (!/^0?[0-7]{3}$/.test(trimmed)) {
          onSftpAction("Enter a valid octal permission mode (e.g. 755 or 644)");
          return;
        }
        const modeValue = parseInt(trimmed, 8) & 0o777;
        const targetPath = joinRemotePath(currentPath, inlineAction.entry.name);
        try {
          if (targetProto === "ftp") {
            await rusttermIpc.ftpChmod(targetTabId, targetPath, modeValue);
          } else {
            await rusttermIpc.sftpChmod(targetTabId, targetPath, modeValue);
          }
          if (!mountedRef.current || activeTabIdRef.current !== targetTabId) return;
          const formatted = modeValue.toString(8).padStart(3, "0");
          setInlineAction(null);
          setSftpNonce((n) => n + 1);
          onSftpAction(`Chmod ${inlineAction.entry.name} → ${formatted}`);
        } catch (err) {
          onSftpAction(`Chmod failed: ${String(err)}`);
        }
        return;
      }

      const val = inlineValue.trim();
      if (!isValidEntryName(val)) {
        onSftpAction("Enter a valid file or folder name (no slashes, '..', or control chars).");
        return;
      }

      try {
        if (inlineAction.kind === "mkdir") {
          const target = joinRemotePath(currentPath, val);
          if (targetProto === "ftp") await rusttermIpc.ftpMkdir(targetTabId, target);
          else await rusttermIpc.sftpMkdir(targetTabId, target);
          if (!mountedRef.current || activeTabIdRef.current !== targetTabId) return;
          onSftpAction(`Created folder ${val}`);
        } else if (inlineAction.kind === "rename") {
          const oldName = inlineAction.oldName;
          if (val === oldName) {
            setInlineAction(null);
            setInlineValue("");
            return;
          }
          const oldPath = joinRemotePath(currentPath, oldName);
          const newPath = joinRemotePath(currentPath, val);
          if (targetProto === "ftp") await rusttermIpc.ftpRename(targetTabId, oldPath, newPath);
          else await rusttermIpc.sftpRename(targetTabId, oldPath, newPath);
          if (!mountedRef.current || activeTabIdRef.current !== targetTabId) return;
          setSelectedFile((prev) => (prev === oldName ? "" : prev));
          onSftpAction(`Renamed ${oldName} → ${val}`);
        }
        setInlineAction(null);
        setInlineValue("");
        setSftpNonce((n) => n + 1);
      } catch (err) {
        onSftpAction(`Action failed: ${String(err)}`);
      }
    };

    const executeConfirmedDelete = async () => {
      if (!activeTab || !canBrowse || !confirmDelete || deleting) return;
      const targetTabId = activeTab.id;
      const targetProto = remoteProtocol;
      const { entry, recursive } = confirmDelete;
      const fullPath = joinRemotePath(currentPath, entry.name);
      setDeleting(true);
      try {
        await deleteRemoteEntry(targetTabId, targetProto, entry, fullPath, recursive);
        if (!mountedRef.current || activeTabIdRef.current !== targetTabId) return;
        setSelectedFile((prev) => (prev === entry.name ? "" : prev));
        setConfirmDelete(null);
        setSftpNonce((n) => n + 1);
        onSftpAction(`Deleted ${entry.name}`);
      } catch (err) {
        if (!mountedRef.current || activeTabIdRef.current !== targetTabId) return;
        setConfirmDelete(null);
        onSftpAction(`Delete failed: ${String(err)}`);
      } finally {
        if (mountedRef.current) setDeleting(false);
      }
    };

    return (
      <div className="sidebar-section">
        <input
          ref={fileInputRef}
          type="file"
          multiple
          style={{ display: "none" }}
          onChange={(e) => {
            if (e.target.files && e.target.files.length > 0) {
              void uploadSidebarFiles(e.target.files);
            }
            e.target.value = "";
          }}
        />

        <div className="sidebar-header">
          <span className="sidebar-title">
            <span
              className={`dot ${
                isRemoteTab && !sftpStatus
                  ? "green"
                  : activeTab?.status === "connecting"
                    ? "yellow"
                    : "muted"
              }`}
            />
            {protocolLabel} ·{" "}
            {isRemoteTab && activeTab ? activeTab.title.replace(/\s*\(.*\)$/, "") : "No Remote"}
          </span>
        </div>

        <div className="sftp-toolbar">
          <button
            type="button"
            className="sftp-tool-btn"
            disabled={!canBrowse}
            onClick={() => onChangeSftpPath(parentRemotePath(currentPath))}
            title="Parent directory"
          >
            <ArrowUp size={11} /> Up
          </button>
          <button
            type="button"
            className={`sftp-tool-btn ${inlineAction?.kind === "mkdir" ? "active" : ""}`}
            disabled={!canBrowse}
            onClick={() => {
              setConfirmDelete(null);
              setInlineAction({ kind: "mkdir" });
              setInlineValue("");
            }}
            title="Create directory"
          >
            <FolderPlus size={11} /> Mkdir
          </button>
          <button
            type="button"
            className="sftp-tool-btn"
            disabled={!canBrowse}
            onClick={() => fileInputRef.current?.click()}
            title="Upload files to current remote folder"
          >
            <Upload size={11} /> Upload
          </button>
          <button
            type="button"
            className="sftp-tool-btn"
            disabled={!canBrowse}
            onClick={() => setSftpNonce((n) => n + 1)}
            title="Refresh directory"
          >
            <RefreshCw size={11} /> Refresh
          </button>
          <button
            type="button"
            className="sftp-tool-btn"
            disabled={!canBrowse || !selectedEntry || selectedEntry.type !== "file"}
            onClick={() => selectedEntry && void downloadSidebarEntry(selectedEntry)}
            title="Download selected file to Downloads"
          >
            <Download size={11} /> Download
          </button>
          <button
            type="button"
            className={`sftp-tool-btn ${inlineAction?.kind === "rename" ? "active" : ""}`}
            disabled={!canBrowse || !selectedEntry}
            onClick={() => selectedEntry && openRenameAction(selectedEntry)}
            title="Rename selected item"
          >
            <Pencil size={11} /> Rename
          </button>
          <button
            type="button"
            className={`sftp-tool-btn ${inlineAction?.kind === "chmod" ? "active" : ""}`}
            disabled={!canBrowse || !selectedEntry}
            onClick={() => selectedEntry && openChmodAction(selectedEntry)}
            title="Change permissions (chmod)"
          >
            <Shield size={11} /> Chmod
          </button>
          <button
            type="button"
            className="sftp-tool-btn danger"
            disabled={!canBrowse || !selectedEntry}
            onClick={() => selectedEntry && openDeleteConfirm(selectedEntry)}
            title="Delete selected item"
          >
            <Trash2 size={11} /> Delete
          </button>
        </div>

        <div className="sftp-path-bar" title={currentPath}>
          {currentPath}
        </div>

        {inlineAction && (
          <form className="sftp-inline-card" onSubmit={submitSidebarInlineAction}>
            {inlineAction.kind === "chmod" ? (
              <>
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
                  <span className="form-label" style={{ fontSize: 11, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                    Chmod &ldquo;{inlineAction.entry.name}&rdquo;
                  </span>
                  <div style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                    <span className="form-label" style={{ fontSize: 10, color: "var(--text-secondary)" }}>
                      Octal
                    </span>
                    <input
                      className="form-input mono"
                      aria-label="Octal permissions"
                      style={{ width: 58, padding: "4px 6px", fontSize: 11 }}
                      maxLength={4}
                      value={chmodOctal}
                      onChange={(e) => handleChmodOctalChange(e.target.value)}
                      autoFocus
                    />
                  </div>
                </div>
                <div className="chmod-grid">
                  {CHMOD_GROUPS.map((group) => (
                    <div
                      key={group.label}
                      style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}
                    >
                      <span className="form-label" style={{ fontSize: 10, width: 42, color: "var(--text-secondary)" }}>
                        {group.label}
                      </span>
                      <div style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                        {group.bits.map((bit) => (
                          <label
                            key={bit.mask}
                            style={{ display: "inline-flex", alignItems: "center", gap: 3, fontSize: 10, cursor: "pointer" }}
                          >
                            <input
                              type="checkbox"
                              checked={(chmodBits & bit.mask) !== 0}
                              onChange={() => toggleChmodBit(bit.mask)}
                            />
                            <span className="mono">{bit.perm}</span>
                          </label>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
                <div style={{ display: "flex", justifyContent: "flex-end", gap: 6 }}>
                  <button type="submit" className="btn btn-primary" style={{ padding: "4px 10px", fontSize: 11 }}>
                    Apply
                  </button>
                  <button
                    type="button"
                    className="btn btn-secondary"
                    style={{ padding: "4px 8px", fontSize: 11 }}
                    onClick={() => setInlineAction(null)}
                  >
                    Cancel
                  </button>
                </div>
              </>
            ) : (
              <>
                <span className="form-label" style={{ fontSize: 11 }}>
                  {inlineAction.kind === "mkdir"
                    ? "New folder name"
                    : `Rename "${inlineAction.oldName}" to`}
                </span>
                <input
                  className="form-input mono"
                  aria-label={inlineAction.kind === "mkdir" ? "New folder name" : "New item name"}
                  style={{ padding: "5px 8px", fontSize: 11 }}
                  value={inlineValue}
                  onChange={(e) => setInlineValue(e.target.value)}
                  autoFocus
                  required
                />
                <div style={{ display: "flex", justifyContent: "flex-end", gap: 6 }}>
                  <button type="submit" className="btn btn-primary" style={{ padding: "4px 10px", fontSize: 11 }}>
                    {inlineAction.kind === "mkdir" ? "Create" : "Rename"}
                  </button>
                  <button
                    type="button"
                    className="btn btn-secondary"
                    style={{ padding: "4px 8px", fontSize: 11 }}
                    onClick={() => {
                      setInlineAction(null);
                      setInlineValue("");
                    }}
                  >
                    Cancel
                  </button>
                </div>
              </>
            )}
          </form>
        )}

        {confirmDelete && (
          <div className="file-confirm-bar">
            <span style={{ fontSize: 11, fontWeight: 600, wordBreak: "break-word" }}>
              Delete {confirmDelete.entry.type === "dir" ? "folder" : "file"} &ldquo;
              {confirmDelete.entry.name}&rdquo;?
            </span>
            {confirmDelete.entry.type === "dir" && (
              <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 10, cursor: "pointer", width: "100%" }}>
                <input
                  type="checkbox"
                  checked={confirmDelete.recursive}
                  onChange={(e) =>
                    setConfirmDelete((prev) =>
                      prev ? { ...prev, recursive: e.target.checked } : prev
                    )
                  }
                />
                <span>Delete recursively (including contents)</span>
              </label>
            )}
            <div style={{ display: "inline-flex", gap: 6, marginLeft: "auto" }}>
              <button
                type="button"
                className="btn btn-danger"
                style={{ padding: "4px 9px", fontSize: 10 }}
                disabled={deleting}
                onClick={() => void executeConfirmedDelete()}
              >
                {deleting ? "Deleting..." : "Confirm Delete"}
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                style={{ padding: "4px 8px", fontSize: 10 }}
                disabled={deleting}
                onClick={() => setConfirmDelete(null)}
              >
                Cancel
              </button>
            </div>
          </div>
        )}

        {sidebarTransfers.length > 0 && (
          <div className="sftp-transfer-strip">
            {sidebarTransfers.slice(0, 3).map((item) => {
              const pct =
                item.totalBytes > 0
                  ? Math.min(100, Math.max(0, Math.round((item.bytesTransferred / item.totalBytes) * 100)))
                  : item.status === "completed"
                    ? 100
                    : 0;
              const statusText =
                item.status === "completed"
                  ? "Done"
                  : item.status === "cancelled"
                    ? "Cancelled"
                    : item.status === "error"
                      ? "Error"
                      : item.totalBytes > 0
                        ? `${pct}%`
                        : "Streaming";

              return (
                <div key={item.transferId} className="sftp-transfer-item">
                  <div style={{ display: "flex", alignItems: "center", gap: 5, minWidth: 0 }}>
                    <span
                      className="mono"
                      style={{
                        fontSize: 10,
                        fontWeight: 700,
                        color: item.direction === "upload" ? "var(--status-cyan)" : "var(--status-green)",
                      }}
                    >
                      {item.direction === "upload" ? "↑" : "↓"}
                    </span>
                    <span
                      className="mono"
                      style={{
                        fontSize: 10,
                        flex: 1,
                        minWidth: 0,
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                      title={item.error ? `${item.filename} — ${item.error}` : item.filename}
                    >
                      {item.filename}
                    </span>
                    <span
                      className="mono"
                      style={{
                        fontSize: 10,
                        fontWeight: 600,
                        color:
                          item.status === "completed"
                            ? "var(--status-green)"
                            : item.status === "cancelled"
                              ? "var(--status-yellow)"
                              : item.status === "error"
                                ? "var(--status-red)"
                                : "var(--status-cyan)",
                      }}
                    >
                      {statusText}
                    </span>
                    {item.status === "active" && item.cancellable ? (
                      <button
                        type="button"
                        className="btn btn-secondary"
                        style={{ padding: "2px 6px", fontSize: 9 }}
                        onClick={() => void cancelSidebarTransfer(item.transferId)}
                      >
                        Cancel
                      </button>
                    ) : item.status !== "active" ? (
                      <button
                        type="button"
                        className="tab-close"
                        aria-label={`Dismiss ${item.filename}`}
                        onClick={() => {
                          clearTransferTimer(item.transferId);
                          setSidebarTransfers((prev) =>
                            prev.filter((t) => t.transferId !== item.transferId)
                          );
                        }}
                      >
                        <X size={10} />
                      </button>
                    ) : null}
                  </div>
                  <div className="transfer-progress-track">
                    <div
                      className="transfer-progress-fill"
                      style={{
                        width: `${pct}%`,
                        background:
                          item.status === "error"
                            ? "var(--status-red)"
                            : item.status === "cancelled"
                              ? "var(--status-yellow)"
                              : undefined,
                      }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        )}

        <div className="sidebar-scroll">
          {sftpStatus ? (
            <div style={{ padding: "12px 8px", fontSize: 11, color: "var(--text-muted)", lineHeight: 1.5 }}>
              {sftpStatus}
            </div>
          ) : (
            sftpEntries.map((entry) => {
              const isParentNav = entry.name === "..";
              const isSelected = !isParentNav && selectedFile === entry.name;
              return (
                <div
                  key={entry.name}
                  role="button"
                  tabIndex={0}
                  className={`sftp-file-row ${isSelected ? "selected" : ""}`}
                  title={
                    isParentNav
                      ? "Parent directory"
                      : entry.type === "file"
                        ? `${entry.name} (${entry.size})`
                        : entry.name
                  }
                  onClick={() => setSelectedFile(isParentNav ? "" : entry.name)}
                  onKeyDown={(e) => {
                    if (e.target !== e.currentTarget) return;
                    if (e.key === "Enter") {
                      e.preventDefault();
                      void openEntry(entry);
                    } else if (e.key === " ") {
                      e.preventDefault();
                      setSelectedFile(isParentNav ? "" : entry.name);
                    }
                  }}
                  onDoubleClick={() => void openEntry(entry)}
                >
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0, flex: 1 }}>
                    {entry.type === "dir" ? (
                      <FolderIcon size={12} color="#f59e0b" style={{ flexShrink: 0 }} />
                    ) : (
                      <FileCode2 size={12} color="#38bdf8" style={{ flexShrink: 0 }} />
                    )}
                    <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {entry.name}
                    </span>
                  </span>

                  <span className="sftp-row-size">{entry.size}</span>

                  {!isParentNav && (
                    <div className="sftp-row-actions">
                      {entry.type === "file" && (
                        <button
                          type="button"
                          className="session-action-btn"
                          title="Download to Downloads"
                          aria-label={`Download ${entry.name}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            void downloadSidebarEntry(entry);
                          }}
                        >
                          <Download size={11} />
                        </button>
                      )}
                      {entry.type === "file" && (
                        <button
                          type="button"
                          className="session-action-btn"
                          title="Edit text"
                          aria-label={`Edit ${entry.name}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            void openEditEntry(entry);
                          }}
                        >
                          <FileCode2 size={11} />
                        </button>
                      )}
                      <button
                        type="button"
                        className="session-action-btn"
                        title="Rename"
                        aria-label={`Rename ${entry.name}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedFile(entry.name);
                          openRenameAction(entry);
                        }}
                      >
                        <Pencil size={11} />
                      </button>
                      <button
                        type="button"
                        className="session-action-btn danger"
                        title="Delete"
                        aria-label={`Delete ${entry.name}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedFile(entry.name);
                          openDeleteConfirm(entry);
                        }}
                      >
                        <Trash2 size={11} />
                      </button>
                    </div>
                  )}
                </div>
              );
            })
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
          <div style={{ display: "flex", gap: 4 }}>
            {macroSubTab === "macros" ? (
              <>
                <button
                  className="sftp-tool-btn"
                  style={{ flex: "none", padding: "4px 7px" }}
                  title={recordingMacro ? "Stop & Save Recording" : "Record keystrokes from active terminal"}
                  onClick={() => (recordingMacro ? onStopRecordMacro(true) : onStartRecordMacro())}
                >
                  {recordingMacro ? (
                    <Square size={11} color="#ef4444" />
                  ) : (
                    <Circle size={11} color="#ef4444" fill="#ef4444" />
                  )}
                  {recordingMacro ? "Stop" : "Rec"}
                </button>
                <button
                  className="sftp-tool-btn"
                  style={{ flex: "none", padding: "4px 8px" }}
                  onClick={onNewMacro}
                >
                  <Plus size={12} /> New
                </button>
              </>
            ) : (
              <button
                className="sftp-tool-btn"
                style={{ flex: "none", padding: "4px 8px" }}
                onClick={() => {
                  if (showSnippetForm && !editingSnippetId) {
                    setShowSnippetForm(false);
                  } else {
                    setEditingSnippetId(null);
                    setSnipName("");
                    setSnipCategory("General");
                    setSnipCommand("");
                    setShowSnippetForm(true);
                  }
                }}
              >
                <Plus size={12} /> New
              </button>
            )}
          </div>
        </div>

        <div className="macro-subtabs">
          <button
            type="button"
            className={`macro-subtab ${macroSubTab === "macros" ? "active" : ""}`}
            onClick={() => setMacroSubTab("macros")}
          >
            Macros ({macros.length})
          </button>
          <button
            type="button"
            className={`macro-subtab ${macroSubTab === "snippets" ? "active" : ""}`}
            onClick={() => setMacroSubTab("snippets")}
          >
            Snippets ({snippets.length})
          </button>
        </div>

        {recordingMacro && (
          <div className="macro-record-bar">
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
              <span style={{ fontSize: 11, fontWeight: 600, color: "#fca5a5" }}>
                Recording · {recordingMacro.tabTitle}
              </span>
              <span className="mono" style={{ fontSize: 10, color: "var(--text-secondary)" }}>
                {recordingMacro.stepCount} step{recordingMacro.stepCount === 1 ? "" : "s"}
              </span>
            </div>
            <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 11, color: "var(--text-secondary)" }}>
              <input
                type="checkbox"
                checked={recordingMacro.captureDelays}
                onChange={onToggleRecordDelays}
                style={{ accentColor: "#f97316" }}
              />
              Capture Delays (&gt;500 ms)
            </label>
            <div style={{ display: "flex", gap: 6 }}>
              <button
                type="button"
                className="btn btn-primary"
                style={{ flex: 1, padding: "4px 8px", fontSize: 10 }}
                onClick={() => onStopRecordMacro(true)}
              >
                Stop &amp; Edit Draft
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                style={{ padding: "4px 8px", fontSize: 10 }}
                onClick={() => onStopRecordMacro(false)}
              >
                Cancel
              </button>
            </div>
          </div>
        )}

        {macroSubTab === "macros" ? (
          <div className="sidebar-scroll">
            {macros.length === 0 ? (
              <div style={{ padding: "14px 8px", fontSize: 11, color: "var(--text-muted)", lineHeight: 1.5 }}>
                No saved macros yet. Click <strong>+ New</strong> to build a multi-step Send/WaitFor/Delay macro, or click <strong>Rec</strong> to record from an active terminal.
              </div>
            ) : (
              macros.map((mac) => {
                const vars = extractMacroVariables(mac);
                const hasWaitFor = mac.steps.some((s) => s.type === "wait_for");
                const isRunningThis = activeMacroRun?.macroId === mac.id;
                const progressList = isRunningThis
                  ? Object.values(activeMacroRun.progressByTab)
                  : [];
                const activeStepMsg = progressList[0]
                  ? `Step ${progressList[0].step_index + 1}/${progressList[0].total_steps}: ${progressList[0].step_kind}`
                  : null;

                return (
                  <div key={mac.id} className="sidebar-footer-card" style={{ gap: 6 }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 4 }}>
                      <span style={{ fontSize: 12, fontWeight: 600, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                        {mac.name}
                      </span>
                      <div style={{ display: "flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
                        <span className="proto-badge local">{mac.category || "General"}</span>
                        <button
                          type="button"
                          className="tab-close"
                          onClick={() => onEditMacro(mac)}
                          title="Edit macro"
                          aria-label={`Edit macro ${mac.name}`}
                        >
                          <Pencil size={11} />
                        </button>
                        <button
                          type="button"
                          className="tab-close"
                          onClick={() => onDeleteMacro(mac.id)}
                          title="Delete macro"
                          aria-label={`Delete macro ${mac.name}`}
                        >
                          <Trash2 size={11} />
                        </button>
                      </div>
                    </div>

                    <div style={{ display: "flex", flexWrap: "wrap", gap: 4, alignItems: "center", fontSize: 10, color: "var(--text-muted)" }}>
                      <span>
                        {mac.steps.length} step{mac.steps.length === 1 ? "" : "s"}
                        {hasWaitFor ? " · WaitFor" : ""}
                      </span>
                      {mac.hotkey && <span className="token-chip">{mac.hotkey}</span>}
                      {vars.map((v) => (
                        <span key={v} className="token-chip">
                          ${"{"}
                          {v}
                          {"}"}
                        </span>
                      ))}
                    </div>

                    {isRunningThis && (
                      <div className="mono" style={{ fontSize: 10, color: "var(--status-cyan)" }}>
                        {activeStepMsg || "Running macro..."}
                      </div>
                    )}

                    <div style={{ display: "flex", gap: 6, marginTop: 2 }}>
                      {isRunningThis ? (
                        <button
                          type="button"
                          className="btn btn-danger"
                          style={{ flex: 1, padding: "4px 8px", fontSize: 10 }}
                          onClick={onCancelMacro}
                        >
                          <Square size={10} /> Stop Macro
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="btn btn-secondary"
                          style={{ flex: 1, padding: "4px 8px", fontSize: 10 }}
                          disabled={!!activeMacroRun}
                          onClick={() => onRunMacro(mac)}
                        >
                          <Play size={10} /> Run Macro
                        </button>
                      )}
                    </div>
                  </div>
                );
              })
            )}
          </div>
        ) : (
          <>
            {showSnippetForm && (
              <form
                className="sidebar-footer-card"
                style={{ gap: 6 }}
                onSubmit={(e) => {
                  e.preventDefault();
                  if (!snipName.trim() || !snipCommand.trim()) return;
                  if (editingSnippetId) {
                    onUpdateSnippet({
                      id: editingSnippetId,
                      name: snipName.trim(),
                      category: snipCategory.trim() || "General",
                      command: snipCommand.trim(),
                    });
                  } else {
                    onCreateSnippet({
                      name: snipName.trim(),
                      category: snipCategory.trim() || "General",
                      command: snipCommand.trim(),
                    });
                  }
                  setEditingSnippetId(null);
                  setSnipName("");
                  setSnipCategory("General");
                  setSnipCommand("");
                  setShowSnippetForm(false);
                }}
              >
                <div className="form-field">
                  <label className="form-label" htmlFor="snip-title-input" style={{ fontSize: 10 }}>
                    Snippet Title
                  </label>
                  <input
                    id="snip-title-input"
                    className="form-input"
                    style={{ padding: "5px 8px", fontSize: 11 }}
                    value={snipName}
                    onChange={(e) => setSnipName(e.target.value)}
                    required
                  />
                </div>
                <div className="form-field">
                  <label className="form-label" htmlFor="snip-cat-input" style={{ fontSize: 10 }}>
                    Category
                  </label>
                  <input
                    id="snip-cat-input"
                    className="form-input"
                    style={{ padding: "5px 8px", fontSize: 11 }}
                    value={snipCategory}
                    onChange={(e) => setSnipCategory(e.target.value)}
                  />
                </div>
                <div className="form-field">
                  <label className="form-label" htmlFor="snip-cmd-input" style={{ fontSize: 10 }}>
                    Command (supports &lt;ENTER&gt;, &lt;TAB&gt;, &lt;CTRL+C&gt;)
                  </label>
                  <textarea
                    id="snip-cmd-input"
                    className="form-input mono"
                    rows={2}
                    style={{ padding: "5px 8px", fontSize: 11, resize: "vertical" }}
                    value={snipCommand}
                    onChange={(e) => setSnipCommand(e.target.value)}
                    required
                  />
                </div>
                <div style={{ display: "flex", gap: 6 }}>
                  <button type="submit" className="btn btn-primary" style={{ flex: 1, padding: "5px 8px", fontSize: 11 }}>
                    {editingSnippetId ? "Update Snippet" : "Save Snippet"}
                  </button>
                  <button
                    type="button"
                    className="btn btn-secondary"
                    style={{ padding: "5px 8px", fontSize: 11 }}
                    onClick={() => {
                      setShowSnippetForm(false);
                      setEditingSnippetId(null);
                    }}
                  >
                    Cancel
                  </button>
                </div>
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
                        <button
                          type="button"
                          className="tab-close"
                          onClick={() => {
                            setEditingSnippetId(sn.id);
                            setSnipName(sn.name);
                            setSnipCategory(sn.category);
                            setSnipCommand(sn.command);
                            setShowSnippetForm(true);
                          }}
                          title="Edit snippet"
                          aria-label={`Edit snippet ${sn.name}`}
                        >
                          <Pencil size={11} />
                        </button>
                        <button
                          type="button"
                          className="tab-close"
                          onClick={() => onDeleteSnippet(sn.id)}
                          title="Delete snippet"
                          aria-label={`Delete snippet ${sn.name}`}
                        >
                          <Trash2 size={11} />
                        </button>
                      </div>
                    </div>
                    <code className="mono" style={{ fontSize: 10, color: "var(--status-cyan)", wordBreak: "break-all", whiteSpace: "pre-wrap" }}>
                      {sn.command}
                    </code>
                    <button
                      type="button"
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
          </>
        )}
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
              {d.running && d.ftpCredentials && (
                <div
                  className="mono"
                  style={{
                    fontSize: 10,
                    padding: "5px 7px",
                    borderRadius: 4,
                    background: "rgba(249, 115, 22, 0.1)",
                    border: "1px solid rgba(249, 115, 22, 0.35)",
                    display: "flex",
                    flexDirection: "column",
                    gap: 4,
                  }}
                >
                  <div style={{ color: "var(--text-secondary)" }}>
                    User: <strong>{d.ftpCredentials.username}</strong>
                  </div>
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
                    <span style={{ color: "var(--status-yellow)", wordBreak: "break-all" }}>
                      Pass: {d.ftpCredentials.password}
                    </span>
                    <button
                      type="button"
                      className="btn btn-secondary"
                      style={{ padding: "2px 6px", fontSize: 9, flexShrink: 0 }}
                      onClick={() => onCopyText("One-time FTP password", d.ftpCredentials!.password)}
                    >
                      <Copy size={9} /> Copy
                    </button>
                  </div>
                </div>
              )}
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
                  const kp = await rusttermIpc.generateSshKey("ed25519", "user@rtermus");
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
                  const kp = await rusttermIpc.generateSshKey("rsa4096", "user@rtermus");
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

export const LeftSidebar = memo(LeftSidebarImpl);
