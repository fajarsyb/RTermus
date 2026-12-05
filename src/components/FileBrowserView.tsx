import { useEffect, useMemo, useRef, useState, type DragEvent, type FormEvent } from "react";
import {
  ArrowDown,
  ArrowUp,
  Columns2,
  Copy,
  Download,
  FileCode2,
  FilePlus,
  Folder as FolderIcon,
  FolderPlus,
  Home,
  Pencil,
  PlugZap,
  RefreshCw,
  Search,
  Send,
  Shield,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import {
  isTauriRuntime,
  rusttermIpc,
  type DefaultLocalDirsDto,
  type TransferProgressEvent,
  type TransferResultDto,
} from "../lib/ipc";
import { hasCrlf, isValidEntryName } from "../lib/validation";
import type {
  ConnectionStatus,
  LocalEntry,
  SessionConfig,
  SftpEntry,
  TerminalTab,
  TransferItem,
} from "../types/rustterm";

interface FileBrowserViewProps {
  tab: TerminalTab;
  session?: SessionConfig;
  onStatusChange: (tabId: string, status: ConnectionStatus) => void;
  onCwdChange: (tabId: string, newCwd: string) => void;
  onEditRemoteFile: (entry: SftpEntry, path: string, protocol: "sftp" | "ftp", tabId: string) => void;
  onScrubPassword?: (tabId: string) => void;
  onNotify: (msg: string) => void;
}

interface RemoteFileEntry extends SftpEntry {
  sizeBytes: number;
}

interface UiTransferItem extends TransferItem {
  cancellable: boolean;
}

interface StreamingTransferJob {
  transferId: string;
  direction: "upload" | "download";
  filename: string;
  totalBytes: number;
  execute: () => Promise<TransferResultDto>;
}

type SortField = "name" | "perms" | "size";
type SortDir = "asc" | "desc";

type InlineActionState =
  | null
  | { kind: "mkdir" }
  | { kind: "newfile" }
  | { kind: "rename"; oldName: string }
  | { kind: "chmod"; entry: RemoteFileEntry };

type DeleteConfirmState =
  | null
  | {
      items: RemoteFileEntry[];
      recursive: boolean;
    };

const MAX_INLINE_UPLOAD_BYTES = 16 * 1024 * 1024;
const BASE64_CHUNK_BYTES = 8192;

const CHMOD_GROUPS = [
  {
    label: "Owner",
    bits: [
      { perm: "r", label: "Read", mask: 0o400 },
      { perm: "w", label: "Write", mask: 0o200 },
      { perm: "x", label: "Exec", mask: 0o100 },
    ],
  },
  {
    label: "Group",
    bits: [
      { perm: "r", label: "Read", mask: 0o040 },
      { perm: "w", label: "Write", mask: 0o020 },
      { perm: "x", label: "Exec", mask: 0o010 },
    ],
  },
  {
    label: "Other",
    bits: [
      { perm: "r", label: "Read", mask: 0o004 },
      { perm: "w", label: "Write", mask: 0o002 },
      { perm: "x", label: "Exec", mask: 0o001 },
    ],
  },
] as const;

function parentRemotePath(p: string): string {
  if (!p || p === "." || p === "/") return "/";
  const cleaned = p.replace(/\/+$/, "");
  const idx = cleaned.lastIndexOf("/");
  if (idx <= 0) return "/";
  return cleaned.slice(0, idx);
}

/** Resolves the parent directory for both POSIX and Windows/UNC local filesystem paths. */
function parentLocalPath(rawPath: string): string {
  const p = rawPath.trim();
  if (!p || p === "/") return "/";
  const winDriveMatch = /^([A-Za-z]:)([\\/].*)?$/.exec(p);
  if (winDriveMatch) {
    const drive = winDriveMatch[1];
    const rest = (winDriveMatch[2] ?? "").replace(/[\\/]+$/, "");
    if (!rest || rest === "\\" || rest === "/") {
      return `${drive}\\`;
    }
    const sep = rest.includes("\\") || p.includes("\\") ? "\\" : "/";
    const lastSep = Math.max(rest.lastIndexOf("\\"), rest.lastIndexOf("/"));
    if (lastSep <= 0) {
      return `${drive}${sep}`;
    }
    return `${drive}${rest.slice(0, lastSep)}`;
  }
  if (p.startsWith("\\\\")) {
    const trimmed = p.replace(/[\\/]+$/, "");
    const parts = trimmed.slice(2).split(/[\\/]+/).filter(Boolean);
    if (parts.length <= 2) return `\\\\${parts.join("\\")}`;
    return `\\\\${parts.slice(0, -1).join("\\")}`;
  }
  const cleaned = p.replace(/\/+$/, "");
  if (!cleaned) return "/";
  const idx = cleaned.lastIndexOf("/");
  if (idx <= 0) return "/";
  return cleaned.slice(0, idx);
}

function joinRemote(base: string, name: string): string {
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

/** Encodes binary buffers in 8 KiB chunks so large inline uploads never overflow call stacks. */
function arrayBufferToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  const chunks: string[] = [];
  for (let i = 0; i < bytes.length; i += BASE64_CHUNK_BYTES) {
    const slice = bytes.subarray(i, Math.min(i + BASE64_CHUNK_BYTES, bytes.length));
    chunks.push(String.fromCharCode(...slice));
  }
  return btoa(chunks.join(""));
}

function deriveStatusFromProgress(ev: TransferProgressEvent): TransferItem["status"] {
  if (ev.cancelled) return "cancelled";
  if (ev.error) return "error";
  if (ev.done) return "completed";
  return "active";
}

function isCancelledMessage(err: unknown): boolean {
  return String(err).toLowerCase().includes("cancel");
}

function pruneSelectionSet(prev: Set<string>, validKeys: Set<string>): Set<string> {
  if (prev.size === 0) return prev;
  const next = new Set<string>();
  for (const key of prev) {
    if (validKeys.has(key)) next.add(key);
  }
  return next.size === prev.size ? prev : next;
}

async function deleteRemoteEntry(
  tabId: string,
  protocol: "sftp" | "ftp",
  entry: RemoteFileEntry,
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

export function FileBrowserView({
  tab,
  session,
  onStatusChange,
  onCwdChange,
  onEditRemoteFile,
  onScrubPassword,
  onNotify,
}: FileBrowserViewProps) {
  const protocol = tab.protocol === "ftp" ? "ftp" : "sftp";
  const [dualPane, setDualPane] = useState(true);
  const [connected, setConnected] = useState(false);
  const [connectNonce, setConnectNonce] = useState(0);
  const [refreshNonce, setRefreshNonce] = useState(0);
  const [pathInput, setPathInput] = useState(tab.cwd || "/");
  const [entries, setEntries] = useState<RemoteFileEntry[]>([]);
  const [statusMessage, setStatusMessage] = useState<string>("Connecting...");
  const [selectedName, setSelectedName] = useState<string>("");
  const [selectedRemoteNames, setSelectedRemoteNames] = useState<Set<string>>(() => new Set());

  // Filter & Sort state (Remote pane)
  const [filterQuery, setFilterQuery] = useState("");
  const [sortField, setSortField] = useState<SortField>("name");
  const [sortDir, setSortDir] = useState<SortDir>("asc");

  // Local PC pane state
  const [defaultDirs, setDefaultDirs] = useState<DefaultLocalDirsDto | null>(null);
  const [localDir, setLocalDir] = useState<string>("");
  const [localPathInput, setLocalPathInput] = useState<string>("");
  const [localEntries, setLocalEntries] = useState<LocalEntry[]>([]);
  const [localLoading, setLocalLoading] = useState<boolean>(false);
  const [localError, setLocalError] = useState<string>("");
  const [localRefreshNonce, setLocalRefreshNonce] = useState(0);
  const [selectedLocalPaths, setSelectedLocalPaths] = useState<Set<string>>(() => new Set());

  // Inline action bar: mkdir | newfile | rename | chmod
  const [inlineAction, setInlineAction] = useState<InlineActionState>(null);
  const [inlineValue, setInlineValue] = useState("");
  const [chmodBits, setChmodBits] = useState<number>(0o644);
  const [chmodOctal, setChmodOctal] = useState<string>("644");

  // Safe delete confirmation bar
  const [confirmDelete, setConfirmDelete] = useState<DeleteConfirmState>(null);
  const [deleting, setDeleting] = useState(false);

  // Transfer Queue state
  const [transfers, setTransfers] = useState<UiTransferItem[]>([]);
  const cancelledIdsRef = useRef<Set<string>>(new Set());

  // Drag-and-drop & file picker refs
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const dragDepthRef = useRef(0);
  const [isDropActive, setIsDropActive] = useState(false);
  const mountedRef = useRef(true);

  // FTP raw command console
  const [rawCmd, setRawCmd] = useState("");
  const [rawOutput, setRawOutput] = useState<string | null>(null);

  const currentDir = tab.cwd || "/";

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    setPathInput(tab.cwd || "/");
    setSelectedName("");
    setSelectedRemoteNames(new Set());
    setConfirmDelete(null);
    setInlineAction(null);
  }, [tab.cwd]);

  // Load default local directories once
  useEffect(() => {
    if (!isTauriRuntime()) return;
    let cancelled = false;
    rusttermIpc
      .localDefaultDirs()
      .then((dirs) => {
        if (cancelled) return;
        setDefaultDirs(dirs);
        setLocalDir((prev) => prev || dirs.home_dir);
        setLocalPathInput((prev) => prev || dirs.home_dir);
      })
      .catch((err) => {
        if (cancelled) return;
        setLocalError(`Local directory error: ${String(err)}`);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  // Load local directory listing
  useEffect(() => {
    if (!dualPane || !localDir || !isTauriRuntime()) return;
    let cancelled = false;
    setLocalLoading(true);
    setLocalError("");
    setLocalPathInput(localDir);
    rusttermIpc
      .localListDir(localDir)
      .then((rows) => {
        if (cancelled) return;
        const validPaths = new Set(rows.filter((r) => !r.is_dir).map((r) => r.path));
        setLocalEntries(rows);
        setSelectedLocalPaths((prev) => pruneSelectionSet(prev, validPaths));
        setLocalLoading(false);
      })
      .catch((err) => {
        if (cancelled) return;
        setLocalEntries([]);
        setSelectedLocalPaths(new Set());
        setLocalError(String(err));
        setLocalLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [dualPane, localDir, localRefreshNonce]);

  // Subscribe to backend streaming transfer progress events for this tab
  useEffect(() => {
    if (!isTauriRuntime()) return;
    let active = true;
    let unlisten: (() => void) | null = null;
    rusttermIpc
      .onTransferProgress((ev) => {
        if (!active || ev.tab_id !== tab.id) return;
        const wasLocallyCancelled = cancelledIdsRef.current.has(ev.transfer_id);
        setTransfers((prev) => {
          const idx = prev.findIndex((item) => item.transferId === ev.transfer_id);
          const nextStatus: TransferItem["status"] = wasLocallyCancelled
            ? "cancelled"
            : deriveStatusFromProgress(ev);
          const nextItem: UiTransferItem = {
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
          const copy = [...prev];
          const existing = copy[idx];
          if (existing.status !== "active" && nextStatus === "active") {
            return prev;
          }
          copy[idx] = {
            ...existing,
            ...nextItem,
            filename: ev.filename || existing.filename,
          };
          return copy;
        });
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
  }, [tab.id]);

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
    setStatusMessage(
      `Connecting to ${protocol.toUpperCase()} ${cfg.host}:${cfg.port ?? (protocol === "ftp" ? 21 : 22)}...`
    );
    onStatusChange(tab.id, "connecting");

    const transientPw = cfg.password;
    if (transientPw) {
      onScrubPassword?.(tab.id);
    }

    const connectPromise =
      protocol === "ftp"
        ? rusttermIpc.openFtpTab({
            tab_id: tab.id,
            host: cfg.host,
            port: cfg.port ?? 21,
            username: cfg.username,
            password: transientPw,
            saved_session_id: cfg.id,
          })
        : rusttermIpc.openSftpTab({
            tab_id: tab.id,
            host: cfg.host,
            port: cfg.port ?? 22,
            username: cfg.username ?? "root",
            password: transientPw,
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
        const filteredRows = rows.filter((r) => r.name !== "." && r.name !== "..");
        const validNames = new Set(filteredRows.map((r) => r.name));
        setEntries(
          filteredRows.map((r) => ({
            name: r.name,
            type: r.is_dir ? "dir" : "file",
            size: r.is_dir ? "-" : formatBytes(r.size),
            sizeBytes: r.is_dir ? 0 : r.size,
            perms: r.permissions,
            mode: r.mode,
          }))
        );
        setSelectedRemoteNames((prev) => pruneSelectionSet(prev, validNames));
        setSelectedName((prev) => (prev && validNames.has(prev) ? prev : ""));
        setConfirmDelete((prev) => {
          if (!prev) return null;
          const remaining = prev.items.filter((item) => validNames.has(item.name));
          return remaining.length > 0 ? { ...prev, items: remaining } : null;
        });
        setStatusMessage("");
      })
      .catch((err) => {
        if (cancelled) return;
        setEntries([]);
        setSelectedRemoteNames(new Set());
        setSelectedName("");
        setConfirmDelete(null);
        setStatusMessage(`List error: ${String(err)}`);
      });

    return () => {
      cancelled = true;
    };
  }, [connected, tab.id, tab.cwd, protocol, refreshNonce]);

  const visibleRemoteEntries = useMemo(() => {
    const q = filterQuery.trim().toLowerCase();
    const filtered = q
      ? entries.filter((e) => e.name.toLowerCase().includes(q))
      : entries;

    return [...filtered].sort((a, b) => {
      if (a.type !== b.type) return a.type === "dir" ? -1 : 1;
      let cmp = 0;
      if (sortField === "name") {
        cmp = a.name.localeCompare(b.name, undefined, { sensitivity: "base", numeric: true });
      } else if (sortField === "perms") {
        cmp = a.perms.localeCompare(b.perms) || a.name.localeCompare(b.name);
      } else {
        cmp = a.sizeBytes - b.sizeBytes || a.name.localeCompare(b.name);
      }
      return sortDir === "asc" ? cmp : -cmp;
    });
  }, [entries, filterQuery, sortField, sortDir]);

  const selectableLocalFiles = useMemo(
    () => localEntries.filter((entry) => !entry.is_dir),
    [localEntries]
  );

  const selectedLocalFiles = useMemo(
    () => selectableLocalFiles.filter((entry) => selectedLocalPaths.has(entry.path)),
    [selectableLocalFiles, selectedLocalPaths]
  );

  const allLocalFilesSelected =
    selectableLocalFiles.length > 0 &&
    selectableLocalFiles.every((entry) => selectedLocalPaths.has(entry.path));

  const allVisibleRemoteSelected =
    visibleRemoteEntries.length > 0 &&
    visibleRemoteEntries.every((entry) => selectedRemoteNames.has(entry.name));

  const selectedRemoteEntries = useMemo(
    () => entries.filter((entry) => selectedRemoteNames.has(entry.name)),
    [entries, selectedRemoteNames]
  );

  const hasNonActiveTransfers = transfers.some((item) => item.status !== "active");

  const seedTransfer = (item: UiTransferItem) => {
    setTransfers((prev) => [item, ...prev]);
  };

  const finalizeTransfer = (
    transferId: string,
    patch: Partial<UiTransferItem>
  ) => {
    setTransfers((prev) =>
      prev.map((item) => (item.transferId === transferId ? { ...item, ...patch } : item))
    );
  };

  const cancelTransfer = async (transferId: string) => {
    cancelledIdsRef.current.add(transferId);
    finalizeTransfer(transferId, {
      status: "cancelled",
      error: "Cancelled by user",
      cancellable: false,
    });
    if (!isTauriRuntime()) return;
    try {
      await rusttermIpc.cancelFileTransfer(transferId);
    } catch {
      // Transfer may have already finished or not entered backend registry yet.
    }
  };

  const navigateLocal = (nextDir: string) => {
    const cleaned = nextDir.trim();
    if (!cleaned) return;
    setSelectedLocalPaths(new Set());
    setLocalDir(cleaned);
    setLocalPathInput(cleaned);
  };

  const toggleLocalSelection = (path: string) => {
    setSelectedLocalPaths((prev) => {
      const next = new Set(prev);
      if (next.has(path)) next.delete(path);
      else next.add(path);
      return next;
    });
  };

  const toggleSelectAllLocal = () => {
    if (allLocalFilesSelected) {
      setSelectedLocalPaths(new Set());
      return;
    }
    setSelectedLocalPaths(new Set(selectableLocalFiles.map((entry) => entry.path)));
  };

  const toggleRemoteSelection = (name: string) => {
    setSelectedRemoteNames((prev) => {
      const next = new Set(prev);
      if (next.has(name)) next.delete(name);
      else next.add(name);
      return next;
    });
  };

  const toggleSelectAllRemote = () => {
    setSelectedRemoteNames((prev) => {
      const next = new Set(prev);
      if (allVisibleRemoteSelected) {
        for (const entry of visibleRemoteEntries) next.delete(entry.name);
      } else {
        for (const entry of visibleRemoteEntries) next.add(entry.name);
      }
      return next;
    });
  };

  const toggleSort = (field: SortField) => {
    if (sortField === field) {
      setSortDir((prev) => (prev === "asc" ? "desc" : "asc"));
    } else {
      setSortField(field);
      setSortDir("asc");
    }
  };

  const renderSortIndicator = (field: SortField) => {
    if (sortField !== field) return null;
    return sortDir === "asc" ? <ArrowUp size={11} /> : <ArrowDown size={11} />;
  };

  const openEntry = async (entry: SftpEntry) => {
    if (!connected) return;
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

  /** Seeds a batch of streaming transfers immediately so Cancel works before progress ticks arrive. */
  const runStreamingBatch = async (jobs: StreamingTransferJob[]) => {
    for (const job of jobs) {
      seedTransfer({
        transferId: job.transferId,
        tabId: tab.id,
        protocol,
        direction: job.direction,
        filename: job.filename,
        bytesTransferred: 0,
        totalBytes: job.totalBytes,
        status: "active",
        cancellable: true,
      });
    }

    let succeeded = 0;
    let lastLocalPath: string | null = null;
    const errors: string[] = [];

    for (const job of jobs) {
      if (cancelledIdsRef.current.has(job.transferId)) continue;
      try {
        const res = await job.execute();
        succeeded += 1;
        lastLocalPath = res.local_path;
        if (!cancelledIdsRef.current.has(job.transferId)) {
          finalizeTransfer(job.transferId, {
            status: "completed",
            bytesTransferred: res.bytes_transferred,
            totalBytes: Math.max(job.totalBytes, res.bytes_transferred),
            cancellable: false,
          });
        }
      } catch (err) {
        const cancelled = cancelledIdsRef.current.has(job.transferId) || isCancelledMessage(err);
        finalizeTransfer(job.transferId, {
          status: cancelled ? "cancelled" : "error",
          error: cancelled ? "Cancelled by user" : String(err),
          cancellable: false,
        });
        if (!cancelled) {
          errors.push(`${job.filename}: ${String(err)}`);
        }
      }
    }

    return { succeeded, errors, lastLocalPath };
  };

  // Stream upload of selected local files via Dual-Pane Local PC pane
  const handleUploadSelectedLocal = async () => {
    if (!connected || selectedLocalFiles.length === 0) return;
    const jobs: StreamingTransferJob[] = selectedLocalFiles.map((file) => {
      const transferId = newTransferId();
      const remotePath = joinRemote(currentDir, file.name);
      return {
        transferId,
        direction: "upload",
        filename: file.name,
        totalBytes: file.size,
        execute: () =>
          protocol === "ftp"
            ? rusttermIpc.ftpUploadFile(tab.id, file.path, remotePath, transferId)
            : rusttermIpc.sftpUploadFile(tab.id, file.path, remotePath, transferId),
      };
    });

    setSelectedLocalPaths(new Set());
    const { succeeded, errors } = await runStreamingBatch(jobs);
    if (!mountedRef.current) return;

    if (succeeded > 0) {
      setRefreshNonce((n) => n + 1);
    }
    if (errors.length > 0 && succeeded === 0) {
      onNotify(`Upload failed (${errors[0]})`);
    } else if (errors.length > 0) {
      onNotify(`Uploaded ${succeeded} file(s); ${errors.length} failed (${errors[0]})`);
    } else if (succeeded > 0) {
      onNotify(
        succeeded === 1 ? `Uploaded ${jobs[0].filename}` : `Uploaded ${succeeded} files`
      );
    }
  };

  // Stream download of one or more remote files
  const downloadRemoteEntries = async (targetEntries: RemoteFileEntry[]) => {
    if (!connected) return;
    const files = targetEntries.filter((entry) => entry.type === "file");
    const skippedDirs = targetEntries.length - files.length;
    if (files.length === 0) {
      onNotify("Select files to download (folders cannot be downloaded directly)");
      return;
    }

    const targetLocalDir = dualPane && localDir.trim() ? localDir.trim() : undefined;
    const jobs: StreamingTransferJob[] = files.map((file) => {
      const transferId = newTransferId();
      const remotePath = joinRemote(currentDir, file.name);
      return {
        transferId,
        direction: "download",
        filename: file.name,
        totalBytes: file.sizeBytes,
        execute: () =>
          protocol === "ftp"
            ? rusttermIpc.ftpDownloadFile(tab.id, remotePath, targetLocalDir, transferId)
            : rusttermIpc.sftpDownloadFile(tab.id, remotePath, targetLocalDir, transferId),
      };
    });

    const { succeeded, errors, lastLocalPath } = await runStreamingBatch(jobs);
    if (!mountedRef.current) return;

    if (succeeded > 0) {
      setLocalRefreshNonce((n) => n + 1);
    }
    const dirHint = skippedDirs > 0 ? ` (${skippedDirs} folder skipped)` : "";
    if (errors.length > 0 && succeeded === 0) {
      onNotify(`Download failed (${errors[0]})`);
    } else if (errors.length > 0) {
      onNotify(`Downloaded ${succeeded} file(s); ${errors.length} failed (${errors[0]})`);
    } else if (succeeded > 0) {
      if (succeeded === 1 && lastLocalPath) {
        onNotify(`Downloaded ${jobs[0].filename} → ${lastLocalPath}${dirHint}`);
      } else {
        onNotify(`Downloaded ${succeeded} files${dirHint}`);
      }
    }
  };

  // Inline HTML5 file uploads (file picker or drag-and-drop) via chunked base64
  const uploadBrowserFiles = async (fileList: FileList | File[]) => {
    if (!connected) {
      onNotify("Connect to remote host before uploading files.");
      return;
    }
    const files = Array.from(fileList);
    if (files.length === 0) return;

    let uploadedCount = 0;
    const errors: string[] = [];
    for (const file of files) {
      if (file.size > MAX_INLINE_UPLOAD_BYTES) {
        errors.push(
          `${file.name} (${formatBytes(file.size)}) exceeds the 16 MiB inline limit — use Dual-Pane streaming upload for larger files`
        );
        continue;
      }
      if (!isValidEntryName(file.name)) {
        errors.push(`Rejected unsafe filename "${file.name}"`);
        continue;
      }

      const transferId = newTransferId();
      seedTransfer({
        transferId,
        tabId: tab.id,
        protocol,
        direction: "upload",
        filename: file.name,
        bytesTransferred: 0,
        totalBytes: file.size,
        status: "active",
        cancellable: false,
      });

      try {
        const buf = await readFileAsArrayBuffer(file);
        const dataB64 = arrayBufferToBase64(buf);
        const remotePath = joinRemote(currentDir, file.name);
        const written =
          protocol === "ftp"
            ? await rusttermIpc.ftpUploadBytes(tab.id, remotePath, dataB64)
            : await rusttermIpc.sftpUploadBytes(tab.id, remotePath, dataB64);
        uploadedCount += 1;
        finalizeTransfer(transferId, {
          status: "completed",
          bytesTransferred: written,
          totalBytes: Math.max(file.size, written),
        });
      } catch (err) {
        finalizeTransfer(transferId, {
          status: "error",
          error: String(err),
        });
        errors.push(`${file.name}: ${String(err)}`);
      }
    }

    if (!mountedRef.current) return;
    if (uploadedCount > 0) {
      setRefreshNonce((n) => n + 1);
    }
    if (errors.length > 0 && uploadedCount === 0) {
      onNotify(errors[0]);
    } else if (errors.length > 0) {
      onNotify(`Uploaded ${uploadedCount} file(s); ${errors.length} skipped/failed (${errors[0]})`);
    } else if (uploadedCount > 0) {
      onNotify(
        uploadedCount === 1
          ? `Uploaded ${files[0].name}`
          : `Uploaded ${uploadedCount} files`
      );
    }
  };

  const handleDragEnter = (e: DragEvent<HTMLDivElement>) => {
    if (!e.dataTransfer?.types?.includes("Files")) return;
    e.preventDefault();
    e.stopPropagation();
    dragDepthRef.current += 1;
    setIsDropActive(true);
  };

  const handleDragOver = (e: DragEvent<HTMLDivElement>) => {
    if (!e.dataTransfer?.types?.includes("Files")) return;
    e.preventDefault();
    e.stopPropagation();
    e.dataTransfer.dropEffect = connected ? "copy" : "none";
  };

  const handleDragLeave = (e: DragEvent<HTMLDivElement>) => {
    if (!e.dataTransfer?.types?.includes("Files")) return;
    e.preventDefault();
    e.stopPropagation();
    dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
    if (dragDepthRef.current === 0) {
      setIsDropActive(false);
    }
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    dragDepthRef.current = 0;
    setIsDropActive(false);

    const items = e.dataTransfer?.items ? Array.from(e.dataTransfer.items) : [];
    const regularFiles: File[] = [];
    let skippedDirs = 0;
    if (items.length > 0) {
      for (const item of items) {
        if (item.kind !== "file") continue;
        const entry = typeof item.webkitGetAsEntry === "function" ? item.webkitGetAsEntry() : null;
        if (entry?.isDirectory) {
          skippedDirs += 1;
          continue;
        }
        const file = item.getAsFile();
        if (file) regularFiles.push(file);
      }
    } else if (e.dataTransfer?.files) {
      regularFiles.push(...Array.from(e.dataTransfer.files));
    }

    if (regularFiles.length > 0) {
      if (skippedDirs > 0) {
        onNotify(
          `Skipped ${skippedDirs} folder(s) (drag-and-drop supports files only); uploading ${regularFiles.length} file(s)...`
        );
      }
      void uploadBrowserFiles(regularFiles);
    } else if (skippedDirs > 0) {
      onNotify("Folder drag-and-drop is not supported — drop individual files or use the Dual-Pane Local PC view.");
    }
  };

  const openChmodEditor = (entry: RemoteFileEntry) => {
    const modeBits = entry.mode != null ? entry.mode & 0o777 : 0o644;
    setConfirmDelete(null);
    setInlineAction({ kind: "chmod", entry });
    setChmodBits(modeBits);
    setChmodOctal(modeBits.toString(8).padStart(3, "0"));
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

  const submitInlineAction = async (e: FormEvent) => {
    e.preventDefault();
    if (!inlineAction) return;

    if (inlineAction.kind === "chmod") {
      const trimmed = chmodOctal.trim();
      if (!/^0?[0-7]{3}$/.test(trimmed)) {
        onNotify("Enter a valid octal permission mode (e.g. 755 or 644)");
        return;
      }
      const modeValue = parseInt(trimmed, 8) & 0o777;
      const targetPath = joinRemote(currentDir, inlineAction.entry.name);
      try {
        if (protocol === "ftp") await rusttermIpc.ftpChmod(tab.id, targetPath, modeValue);
        else await rusttermIpc.sftpChmod(tab.id, targetPath, modeValue);
        const formatted = modeValue.toString(8).padStart(3, "0");
        onNotify(`Updated permissions on ${inlineAction.entry.name} to ${formatted}`);
        setInlineAction(null);
        setRefreshNonce((n) => n + 1);
      } catch (err) {
        onNotify(`Chmod failed: ${String(err)}`);
      }
      return;
    }

    const val = inlineValue.trim();
    if (!isValidEntryName(val)) {
      onNotify(
        "Enter a valid file or folder name (cannot be '.', '..', contain '/' or '\\\\', or control characters)."
      );
      return;
    }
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
        const oldName = inlineAction.oldName;
        const oldPath = joinRemote(currentDir, oldName);
        const newPath = joinRemote(currentDir, val);
        if (protocol === "ftp") await rusttermIpc.ftpRename(tab.id, oldPath, newPath);
        else await rusttermIpc.sftpRename(tab.id, oldPath, newPath);
        setSelectedRemoteNames((prev) => {
          if (!prev.has(oldName)) return prev;
          const next = new Set(prev);
          next.delete(oldName);
          return next;
        });
        setSelectedName((prev) => (prev === oldName ? "" : prev));
        onNotify(`Renamed ${oldName} → ${val}`);
      }
      setInlineAction(null);
      setInlineValue("");
      setRefreshNonce((n) => n + 1);
    } catch (err) {
      onNotify(`Action failed: ${String(err)}`);
    }
  };

  const executeConfirmedDelete = async () => {
    if (!confirmDelete || deleting) return;
    setDeleting(true);
    const { items, recursive } = confirmDelete;
    const deletedNames: string[] = [];
    const errors: string[] = [];

    for (const item of items) {
      const fullPath = joinRemote(currentDir, item.name);
      try {
        await deleteRemoteEntry(tab.id, protocol, item, fullPath, recursive);
        deletedNames.push(item.name);
      } catch (err) {
        errors.push(`${item.name}: ${String(err)}`);
      }
    }

    setDeleting(false);
    setConfirmDelete(null);

    if (deletedNames.length > 0) {
      setSelectedRemoteNames((prev) => {
        const next = new Set(prev);
        for (const name of deletedNames) next.delete(name);
        return next;
      });
      setRefreshNonce((n) => n + 1);
    }

    if (errors.length === 0) {
      onNotify(
        deletedNames.length === 1
          ? `Deleted ${deletedNames[0]}`
          : `Deleted ${deletedNames.length} items`
      );
    } else if (deletedNames.length > 0) {
      onNotify(`Deleted ${deletedNames.length} item(s); ${errors.length} failed (${errors[0]})`);
    } else {
      onNotify(`Delete failed: ${errors[0]}`);
    }
  };

  const copyRemotePath = (entryName: string) => {
    const fullPath = joinRemote(currentDir, entryName);
    if (!navigator.clipboard?.writeText) {
      onNotify(`Remote path: ${fullPath}`);
      return;
    }
    navigator.clipboard
      .writeText(fullPath)
      .then(() => onNotify(`Copied path: ${fullPath}`))
      .catch(() => onNotify(`Remote path: ${fullPath}`));
  };

  const runRawFtp = async (e: FormEvent) => {
    e.preventDefault();
    if (!rawCmd.trim() || protocol !== "ftp") return;
    if (hasCrlf(rawCmd)) {
      setRawOutput("Error: FTP command must not contain CR/LF control characters");
      return;
    }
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
      <input
        ref={fileInputRef}
        type="file"
        multiple
        style={{ display: "none" }}
        onChange={(e) => {
          if (e.target.files && e.target.files.length > 0) {
            void uploadBrowserFiles(e.target.files);
          }
          e.target.value = "";
        }}
      />

      <div className="protocol-toolbar">
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <span className={`proto-badge ${protocol}`}>{protocol.toUpperCase()}</span>
          <span className="mono" style={{ fontSize: 12, fontWeight: 600 }}>
            {tab.hostLabel}
          </span>
          <span className={`dot ${connected ? "green" : tab.status === "connecting" ? "yellow" : "red"}`} />
        </div>

        <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
          <button
            className="btn btn-secondary"
            style={{ padding: "5px 9px", fontSize: 11 }}
            disabled={!connected}
            onClick={() => onCwdChange(tab.id, parentRemotePath(currentDir))}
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
            onClick={() => fileInputRef.current?.click()}
          >
            <Upload size={12} /> Upload Files
          </button>
          <button
            className="btn btn-secondary"
            style={{ padding: "5px 9px", fontSize: 11 }}
            disabled={!connected}
            onClick={() => {
              setConfirmDelete(null);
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
              setConfirmDelete(null);
              setInlineAction({ kind: "newfile" });
              setInlineValue("");
            }}
          >
            <FilePlus size={12} /> New File
          </button>

          {selectedRemoteEntries.length > 0 && (
            <>
              <button
                className="btn btn-primary"
                style={{ padding: "5px 9px", fontSize: 11 }}
                disabled={!connected}
                onClick={() => void downloadRemoteEntries(selectedRemoteEntries)}
              >
                <Download size={12} /> Download Selected ({selectedRemoteEntries.length})
              </button>
              <button
                className="btn btn-danger"
                style={{ padding: "5px 9px", fontSize: 11 }}
                disabled={!connected}
                onClick={() => {
                  setInlineAction(null);
                  setConfirmDelete({ items: selectedRemoteEntries, recursive: false });
                }}
              >
                <Trash2 size={12} /> Delete Selected ({selectedRemoteEntries.length})
              </button>
            </>
          )}

          <button
            className={`btn ${dualPane ? "btn-primary" : "btn-secondary"}`}
            style={{ padding: "5px 9px", fontSize: 11 }}
            aria-pressed={dualPane}
            onClick={() => setDualPane((v) => !v)}
          >
            <Columns2 size={12} /> Dual Pane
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

      <div className={`file-manager-split${dualPane ? "" : " single-pane"}`}>
        {dualPane && (
          <div className="file-pane">
            <div className="file-pane-header">
              <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                <span style={{ fontSize: 12, fontWeight: 700 }}>Local PC</span>
                <span style={{ fontSize: 11, color: "var(--text-muted)" }}>
                  ({localEntries.length})
                </span>
              </div>
              <div style={{ display: "flex", gap: 4, flexWrap: "wrap", alignItems: "center" }}>
                <button
                  className="btn btn-secondary"
                  style={{ padding: "4px 7px", fontSize: 11 }}
                  disabled={!defaultDirs?.home_dir}
                  onClick={() => defaultDirs && navigateLocal(defaultDirs.home_dir)}
                  title="Home folder"
                >
                  <Home size={11} /> Home
                </button>
                <button
                  className="btn btn-secondary"
                  style={{ padding: "4px 7px", fontSize: 11 }}
                  disabled={!defaultDirs?.downloads_dir}
                  onClick={() => defaultDirs && navigateLocal(defaultDirs.downloads_dir)}
                  title="Downloads folder"
                >
                  <Download size={11} /> Downloads
                </button>
                <button
                  className="btn btn-secondary"
                  style={{ padding: "4px 7px", fontSize: 11 }}
                  disabled={!localDir}
                  onClick={() => localDir && navigateLocal(parentLocalPath(localDir))}
                  title="Parent local directory"
                >
                  <ArrowUp size={11} /> Up
                </button>
                <button
                  className="btn btn-secondary"
                  style={{ padding: "4px 7px", fontSize: 11 }}
                  disabled={!localDir}
                  onClick={() => setLocalRefreshNonce((n) => n + 1)}
                  title="Refresh local directory"
                >
                  <RefreshCw size={11} /> Refresh
                </button>
                <button
                  className="btn btn-primary"
                  style={{ padding: "4px 8px", fontSize: 11 }}
                  disabled={!connected || selectedLocalFiles.length === 0}
                  onClick={() => void handleUploadSelectedLocal()}
                  title="Stream selected local files to remote directory"
                >
                  {selectedLocalFiles.length > 0
                    ? `Upload → (${selectedLocalFiles.length})`
                    : "Upload →"}
                </button>
              </div>
            </div>

            <form
              className="protocol-path-row"
              onSubmit={(e) => {
                e.preventDefault();
                if (localPathInput.trim()) navigateLocal(localPathInput.trim());
              }}
            >
              <span className="form-label" style={{ fontSize: 11, whiteSpace: "nowrap" }}>
                Local Path
              </span>
              <input
                className="form-input mono"
                aria-label="Local directory path"
                style={{ padding: "5px 9px", fontSize: 12 }}
                value={localPathInput}
                onChange={(e) => setLocalPathInput(e.target.value)}
              />
              <button
                type="submit"
                className="btn btn-secondary"
                style={{ padding: "5px 10px", fontSize: 11 }}
              >
                Go
              </button>
            </form>

            <div className="file-browser-table-wrap">
              {!isTauriRuntime() ? (
                <div style={{ padding: 16, fontSize: 12, color: "var(--text-secondary)" }}>
                  Native Tauri runtime required.
                </div>
              ) : localLoading ? (
                <div style={{ padding: 16, fontSize: 12, color: "var(--text-secondary)" }}>
                  Loading local directory...
                </div>
              ) : localError ? (
                <div style={{ padding: 16, fontSize: 12, color: "var(--status-red)" }}>
                  {localError}
                </div>
              ) : localEntries.length === 0 ? (
                <div style={{ padding: 16, fontSize: 12, color: "var(--text-muted)" }}>
                  Empty local directory
                </div>
              ) : (
                <table className="file-browser-table">
                  <thead>
                    <tr>
                      <th style={{ width: 32 }}>
                        <input
                          type="checkbox"
                          aria-label="Select all local files"
                          checked={allLocalFilesSelected}
                          disabled={selectableLocalFiles.length === 0}
                          onChange={toggleSelectAllLocal}
                        />
                      </th>
                      <th>Name</th>
                      <th style={{ width: 90 }}>Size</th>
                    </tr>
                  </thead>
                  <tbody>
                    {localEntries.map((entry) => {
                      const isChecked = !entry.is_dir && selectedLocalPaths.has(entry.path);
                      return (
                        <tr
                          key={entry.path}
                          className={isChecked ? "selected" : ""}
                          onClick={() => {
                            if (!entry.is_dir) toggleLocalSelection(entry.path);
                          }}
                          onDoubleClick={() => {
                            if (entry.is_dir) navigateLocal(entry.path);
                          }}
                        >
                          <td onClick={(e) => e.stopPropagation()}>
                            {!entry.is_dir ? (
                              <input
                                type="checkbox"
                                aria-label={`Select local file ${entry.name}`}
                                checked={isChecked}
                                onChange={() => toggleLocalSelection(entry.path)}
                              />
                            ) : null}
                          </td>
                          <td title={entry.path}>
                            <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                              {entry.is_dir ? (
                                <FolderIcon size={14} color="#f59e0b" />
                              ) : (
                                <FileCode2 size={14} color="#38bdf8" />
                              )}
                              <span>{entry.name}</span>
                            </span>
                          </td>
                          <td
                            className="mono"
                            style={{ color: "var(--text-secondary)" }}
                            title={entry.is_dir ? undefined : `${entry.size} bytes`}
                          >
                            {entry.is_dir ? "-" : formatBytes(entry.size)}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        )}

        <div
          className={`file-pane${isDropActive ? " file-drop-active" : ""}`}
          onDragEnter={handleDragEnter}
          onDragOver={handleDragOver}
          onDragLeave={handleDragLeave}
          onDrop={handleDrop}
        >
          <div className="file-pane-header">
            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <span style={{ fontSize: 12, fontWeight: 700 }}>
                Remote ({protocol.toUpperCase()})
              </span>
              <span style={{ fontSize: 11, color: "var(--text-muted)" }}>
                {visibleRemoteEntries.length}
                {filterQuery.trim() ? ` / ${entries.length}` : ""} items
              </span>
              {selectedRemoteEntries.length > 0 && (
                <span style={{ fontSize: 11, color: "var(--accent-rust)", fontWeight: 600 }}>
                  {selectedRemoteEntries.length} selected
                </span>
              )}
            </div>

            <div className="search-input-wrap" style={{ padding: "4px 8px", minWidth: 180 }}>
              <Search size={12} color="#5c6982" />
              <span className="form-label" style={{ fontSize: 10, color: "var(--text-muted)" }}>
                Filter
              </span>
              <input
                className="search-input"
                aria-label="Filter remote files"
                style={{ fontSize: 11 }}
                value={filterQuery}
                onChange={(e) => setFilterQuery(e.target.value)}
              />
              {filterQuery && (
                <button
                  type="button"
                  aria-label="Clear filter"
                  onClick={() => setFilterQuery("")}
                  style={{ display: "inline-flex", color: "var(--text-muted)" }}
                >
                  <X size={11} />
                </button>
              )}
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
              aria-label="Remote directory path"
              style={{ padding: "5px 9px", fontSize: 12 }}
              value={pathInput}
              onChange={(e) => setPathInput(e.target.value)}
            />
            <button
              type="submit"
              className="btn btn-secondary"
              style={{ padding: "5px 10px", fontSize: 11 }}
              disabled={!connected}
            >
              Go
            </button>
          </form>

          {inlineAction && (
            <form
              className="protocol-inline-bar"
              onSubmit={submitInlineAction}
              style={
                inlineAction.kind === "chmod"
                  ? { flexDirection: "column", alignItems: "stretch", gap: 8 }
                  : undefined
              }
            >
              {inlineAction.kind === "chmod" ? (
                <>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <span className="form-label" style={{ fontSize: 11, whiteSpace: "nowrap" }}>
                      Chmod "{inlineAction.entry.name}"
                    </span>
                    <span className="form-label" style={{ fontSize: 11 }}>
                      Octal
                    </span>
                    <input
                      className="form-input mono"
                      aria-label="Octal permissions"
                      style={{ width: 72, padding: "4px 8px", fontSize: 12 }}
                      maxLength={4}
                      value={chmodOctal}
                      onChange={(e) => handleChmodOctalChange(e.target.value)}
                      autoFocus
                    />
                    <button
                      type="submit"
                      className="btn btn-primary"
                      style={{ padding: "5px 12px", fontSize: 11 }}
                    >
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
                  </div>
                  <div className="chmod-grid">
                    {CHMOD_GROUPS.map((group) => (
                      <div
                        key={group.label}
                        style={{ display: "flex", alignItems: "center", gap: 8 }}
                      >
                        <span
                          className="form-label"
                          style={{ fontSize: 11, width: 46, color: "var(--text-secondary)" }}
                        >
                          {group.label}
                        </span>
                        {group.bits.map((bit) => (
                          <label
                            key={bit.mask}
                            style={{
                              display: "inline-flex",
                              alignItems: "center",
                              gap: 4,
                              fontSize: 11,
                              cursor: "pointer",
                            }}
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
                    ))}
                  </div>
                </>
              ) : (
                <>
                  <span className="form-label" style={{ fontSize: 11, whiteSpace: "nowrap" }}>
                    {inlineAction.kind === "mkdir"
                      ? "Folder Name"
                      : inlineAction.kind === "newfile"
                        ? "File Name"
                        : `Rename "${inlineAction.oldName}" to`}
                  </span>
                  <input
                    className="form-input mono"
                    aria-label={
                      inlineAction.kind === "mkdir"
                        ? "New folder name"
                        : inlineAction.kind === "newfile"
                          ? "New file name"
                          : "New item name"
                    }
                    style={{ padding: "5px 9px", fontSize: 12 }}
                    value={inlineValue}
                    onChange={(e) => setInlineValue(e.target.value)}
                    autoFocus
                    required
                  />
                  <button
                    type="submit"
                    className="btn btn-primary"
                    style={{ padding: "5px 12px", fontSize: 11 }}
                  >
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
                </>
              )}
            </form>
          )}

          {confirmDelete && (
            <div className="file-confirm-bar">
              <span style={{ fontSize: 12, fontWeight: 600 }}>
                {confirmDelete.items.length === 1
                  ? `Delete ${confirmDelete.items[0].type === "dir" ? "folder" : "file"} "${confirmDelete.items[0].name}"?`
                  : `Delete ${confirmDelete.items.length} selected items?`}
              </span>
              {confirmDelete.items.some((item) => item.type === "dir") && (
                <label
                  style={{
                    display: "inline-flex",
                    alignItems: "center",
                    gap: 6,
                    fontSize: 11,
                    cursor: "pointer",
                  }}
                >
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
                  style={{ padding: "4px 10px", fontSize: 11 }}
                  disabled={deleting}
                  onClick={() => void executeConfirmedDelete()}
                >
                  {deleting ? "Deleting..." : "Confirm Delete"}
                </button>
                <button
                  type="button"
                  className="btn btn-secondary"
                  style={{ padding: "4px 10px", fontSize: 11 }}
                  disabled={deleting}
                  onClick={() => setConfirmDelete(null)}
                >
                  Cancel
                </button>
              </div>
            </div>
          )}

          <div className="file-browser-table-wrap">
            {isDropActive && (
              <div
                style={{
                  padding: "8px 14px",
                  fontSize: 11,
                  fontWeight: 600,
                  color: "var(--status-cyan)",
                  background: "var(--status-cyan-soft)",
                  borderBottom: "1px solid var(--border-subtle)",
                }}
              >
                Drop files here to upload into {currentDir}
              </div>
            )}

            {statusMessage ? (
              <div style={{ padding: 20, fontSize: 12, color: "var(--text-secondary)" }}>
                {statusMessage}
              </div>
            ) : visibleRemoteEntries.length === 0 ? (
              <div style={{ padding: 20, fontSize: 12, color: "var(--text-muted)" }}>
                {filterQuery.trim() ? "No matching files or folders" : "Empty directory"}
              </div>
            ) : (
              <table className="file-browser-table">
                <thead>
                  <tr>
                    <th style={{ width: 32 }}>
                      <input
                        type="checkbox"
                        aria-label="Select all visible remote items"
                        checked={allVisibleRemoteSelected}
                        onChange={toggleSelectAllRemote}
                      />
                    </th>
                    <th>
                      <button
                        type="button"
                        onClick={() => toggleSort("name")}
                        style={{
                          display: "inline-flex",
                          alignItems: "center",
                          gap: 4,
                          fontWeight: 600,
                        }}
                      >
                        Name {renderSortIndicator("name")}
                      </button>
                    </th>
                    <th style={{ width: 118 }}>
                      <button
                        type="button"
                        onClick={() => toggleSort("perms")}
                        style={{
                          display: "inline-flex",
                          alignItems: "center",
                          gap: 4,
                          fontWeight: 600,
                        }}
                      >
                        Permissions {renderSortIndicator("perms")}
                      </button>
                    </th>
                    <th style={{ width: 92 }}>
                      <button
                        type="button"
                        onClick={() => toggleSort("size")}
                        style={{
                          display: "inline-flex",
                          alignItems: "center",
                          gap: 4,
                          fontWeight: 600,
                        }}
                      >
                        Size {renderSortIndicator("size")}
                      </button>
                    </th>
                    <th style={{ width: 162, textAlign: "right" }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleRemoteEntries.map((entry) => {
                    const isChecked = selectedRemoteNames.has(entry.name);
                    const isSelected = selectedName === entry.name || isChecked;
                    return (
                      <tr
                        key={entry.name}
                        className={isSelected ? "selected" : ""}
                        onClick={() => setSelectedName(entry.name)}
                        onDoubleClick={() => void openEntry(entry)}
                      >
                        <td onClick={(e) => e.stopPropagation()}>
                          <input
                            type="checkbox"
                            aria-label={`Select ${entry.name}`}
                            checked={isChecked}
                            onChange={() => toggleRemoteSelection(entry.name)}
                          />
                        </td>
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
                        <td
                          className="mono"
                          style={{ color: "var(--text-muted)" }}
                          title={
                            entry.mode != null
                              ? `Octal ${(entry.mode & 0o777).toString(8).padStart(3, "0")}`
                              : undefined
                          }
                        >
                          {entry.perms}
                        </td>
                        <td
                          className="mono"
                          style={{ color: "var(--text-secondary)" }}
                          title={entry.type === "file" ? `${entry.sizeBytes} bytes` : undefined}
                        >
                          {entry.size}
                        </td>
                        <td style={{ textAlign: "right" }}>
                          <div style={{ display: "inline-flex", gap: 3 }}>
                            {entry.type === "file" && (
                              <button
                                type="button"
                                className="session-action-btn"
                                style={{ opacity: 1 }}
                                title={
                                  dualPane
                                    ? `Download to ${localDir || "local folder"}`
                                    : "Download to Downloads folder"
                                }
                                aria-label={`Download ${entry.name}`}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  void downloadRemoteEntries([entry]);
                                }}
                              >
                                <Download size={12} />
                              </button>
                            )}
                            {entry.type === "file" && (
                              <button
                                type="button"
                                className="session-action-btn"
                                style={{ opacity: 1 }}
                                title="Edit text"
                                aria-label={`Edit ${entry.name}`}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  void openEntry(entry);
                                }}
                              >
                                <FileCode2 size={12} />
                              </button>
                            )}
                            <button
                              type="button"
                              className="session-action-btn"
                              style={{ opacity: 1 }}
                              title="Permissions (chmod)"
                              aria-label={`Chmod ${entry.name}`}
                              onClick={(e) => {
                                e.stopPropagation();
                                openChmodEditor(entry);
                              }}
                            >
                              <Shield size={12} />
                            </button>
                            <button
                              type="button"
                              className="session-action-btn"
                              style={{ opacity: 1 }}
                              title="Rename"
                              aria-label={`Rename ${entry.name}`}
                              onClick={(e) => {
                                e.stopPropagation();
                                setConfirmDelete(null);
                                setInlineAction({ kind: "rename", oldName: entry.name });
                                setInlineValue(entry.name);
                              }}
                            >
                              <Pencil size={12} />
                            </button>
                            <button
                              type="button"
                              className="session-action-btn"
                              style={{ opacity: 1 }}
                              title="Copy remote path"
                              aria-label={`Copy path of ${entry.name}`}
                              onClick={(e) => {
                                e.stopPropagation();
                                copyRemotePath(entry.name);
                              }}
                            >
                              <Copy size={12} />
                            </button>
                            <button
                              type="button"
                              className="session-action-btn danger"
                              style={{ opacity: 1 }}
                              title="Delete"
                              aria-label={`Delete ${entry.name}`}
                              onClick={(e) => {
                                e.stopPropagation();
                                setInlineAction(null);
                                setConfirmDelete({ items: [entry], recursive: false });
                              }}
                            >
                              <Trash2 size={12} />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        </div>
      </div>

      <div className="transfer-queue-panel">
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 8,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <span style={{ fontSize: 11, fontWeight: 700, color: "var(--text-secondary)" }}>
              Transfer Queue
            </span>
            <span className="mono" style={{ fontSize: 10, color: "var(--text-muted)" }}>
              {transfers.filter((t) => t.status === "active").length} active / {transfers.length} total
            </span>
          </div>
          <button
            type="button"
            className="btn btn-secondary"
            style={{ padding: "3px 8px", fontSize: 10 }}
            disabled={!hasNonActiveTransfers}
            onClick={() =>
              setTransfers((prev) => {
                for (const item of prev) {
                  if (item.status !== "active") {
                    cancelledIdsRef.current.delete(item.transferId);
                  }
                }
                return prev.filter((item) => item.status === "active");
              })
            }
          >
            Clear Completed
          </button>
        </div>

        {transfers.length > 0 && (
          <div style={{ display: "flex", flexDirection: "column", gap: 4, maxHeight: 132, overflowY: "auto" }}>
            {transfers.map((item) => {
              const pct =
                item.totalBytes > 0
                  ? Math.min(100, Math.max(0, Math.round((item.bytesTransferred / item.totalBytes) * 100)))
                  : item.status === "completed"
                    ? 100
                    : 0;
              const byteText =
                item.totalBytes > 0
                  ? `${formatBytes(item.bytesTransferred)} / ${formatBytes(item.totalBytes)}`
                  : item.status === "active" && item.bytesTransferred > 0
                    ? `${formatBytes(item.bytesTransferred)} / ?`
                    : formatBytes(item.bytesTransferred);
              const badgeColor =
                item.status === "completed"
                  ? "var(--status-green)"
                  : item.status === "cancelled"
                    ? "var(--status-yellow)"
                    : item.status === "error"
                      ? "var(--status-red)"
                      : "var(--status-cyan)";
              const statusLabel =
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
                <div key={item.transferId} className="transfer-row">
                  <span
                    className="mono"
                    style={{ fontWeight: 700, color: item.direction === "upload" ? "#38bdf8" : "#22c55e" }}
                    title={item.direction === "upload" ? "Upload" : "Download"}
                  >
                    {item.direction === "upload" ? "↑" : "↓"}
                  </span>
                  <span
                    className="mono"
                    style={{
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                      flex: 1,
                      minWidth: 0,
                    }}
                    title={item.error ? `${item.filename} — ${item.error}` : item.filename}
                  >
                    {item.filename}
                  </span>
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
                  <span className="mono" style={{ fontSize: 10, color: "var(--text-muted)", whiteSpace: "nowrap" }}>
                    {byteText}
                  </span>
                  <span
                    className="mono"
                    style={{ fontSize: 10, fontWeight: 600, color: badgeColor, whiteSpace: "nowrap" }}
                    title={item.error}
                  >
                    {statusLabel}
                  </span>
                  {item.status === "active" && item.cancellable && (
                    <button
                      type="button"
                      className="btn btn-secondary"
                      style={{ padding: "2px 7px", fontSize: 10 }}
                      onClick={() => void cancelTransfer(item.transferId)}
                    >
                      Cancel
                    </button>
                  )}
                </div>
              );
            })}
          </div>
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
              aria-label="Raw FTP command"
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
            <div
              className="mono"
              style={{ fontSize: 11, color: "var(--status-cyan)", marginTop: 6, whiteSpace: "pre-wrap" }}
            >
              {rawOutput}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
