import { memo, useEffect, useRef, useState } from "react";
import {
  Activity,
  Camera,
  ChevronDown,
  Clipboard,
  ClipboardPaste,
  Copy,
  Eye,
  EyeOff,
  ExternalLink,
  Keyboard,
  Lock,
  Maximize2,
  Minimize2,
  Monitor,
  Pencil,
  Plug,
  Power,
  RefreshCw,
  Send,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Unlock,
} from "lucide-react";
import {
  isTauriRuntime,
  rusttermIpc,
  type RemoteCertMismatchEvent,
  type RemoteCertPromptEvent,
  type RemoteClientStatusDto,
  type RemoteFrameCopyEvent,
  type RemoteFrameEvent,
  type RemoteProbeResultDto,
  type X11EnvDto,
} from "../lib/ipc";
import type {
  ClipboardHistoryItem,
  ConnectionStatus,
  SessionConfig,
  TerminalTab,
} from "../types/rustterm";

interface RemoteDesktopViewProps {
  tab: TerminalTab;
  session?: SessionConfig;
  vaultUnlocked?: boolean;
  clipboardHistory: ClipboardHistoryItem[];
  openRemoteCount: number;
  onRecordClipboard: (source: string, text: string) => void;
  onStatusChange: (tabId: string, status: ConnectionStatus) => void;
  onEditSession: (session: SessionConfig) => void;
  onCopyText: (label: string, value: string) => void;
  onScrubPassword?: (tabId: string) => void;
  onNotify: (msg: string) => void;
}

type ViewerPhase = "login" | "connecting" | "connected";
type ToolbarMenu = null | "keys" | "type" | "clipboard";

const SPECIAL_KEY_ITEMS: Array<{ id: string; label: string; hint: string }> = [
  { id: "ctrl_alt_del", label: "Ctrl + Alt + Del", hint: "Security Attention" },
  { id: "alt_tab", label: "Alt + Tab", hint: "Switch Window" },
  { id: "win", label: "Win / Start", hint: "Start Menu" },
  { id: "win_r", label: "Win + R", hint: "Run Dialog" },
  { id: "win_l", label: "Win + L", hint: "Lock Screen" },
  { id: "win_d", label: "Win + D", hint: "Show Desktop" },
  { id: "ctrl_shift_esc", label: "Ctrl + Shift + Esc", hint: "Task Manager" },
  { id: "alt_f4", label: "Alt + F4", hint: "Close Window" },
  { id: "print_screen", label: "Print Screen", hint: "Remote Capture" },
];

function decodeBase64ToRgba(b64: string): Uint8ClampedArray<ArrayBuffer> {
  const bin = window.atob(b64);
  const buf = new ArrayBuffer(bin.length);
  const out = new Uint8ClampedArray(buf);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function parseResolution(
  spec: string | undefined,
  containerEl: HTMLDivElement | null
): { width: number; height: number } {
  if (spec && spec !== "dynamic") {
    const parts = spec.toLowerCase().split("x");
    if (parts.length === 2) {
      const w = Number(parts[0]);
      const h = Number(parts[1]);
      if (Number.isFinite(w) && Number.isFinite(h) && w >= 640 && h >= 480) {
        return { width: Math.round(w), height: Math.round(h) };
      }
    }
  }
  if (containerEl) {
    const rect = containerEl.getBoundingClientRect();
    const w = Math.max(800, Math.min(2560, Math.floor(rect.width / 4) * 4));
    const h = Math.max(600, Math.min(1440, Math.floor((rect.height - 44) / 4) * 4));
    if (w >= 800 && h >= 600) {
      return { width: w, height: h };
    }
  }
  return { width: 1280, height: 800 };
}

function mapMouseButton(btn: number): "left" | "middle" | "right" {
  if (btn === 1) return "middle";
  if (btn === 2) return "right";
  return "left";
}

type PendingCanvasOp =
  | { kind: "frame"; ev: RemoteFrameEvent }
  | { kind: "copy"; ev: RemoteFrameCopyEvent };

const MAX_PENDING_CANVAS_OPS = 2048;

function RemoteDesktopViewImpl({
  tab,
  session,
  vaultUnlocked = false,
  clipboardHistory,
  openRemoteCount,
  onRecordClipboard,
  onStatusChange,
  onEditSession,
  onCopyText,
  onScrubPassword,
  onNotify,
}: RemoteDesktopViewProps) {
  const cfg = session ?? tab.sessionConfig;
  const protocol = (
    tab.protocol === "vnc" || tab.protocol === "xdmcp" ? tab.protocol : "rdp"
  ) as "rdp" | "vnc" | "xdmcp";
  const supportsEmbedded = protocol === "rdp" || protocol === "vnc";
  const defaultPort = protocol === "rdp" ? 3389 : protocol === "vnc" ? 5900 : 177;
  const port = cfg?.port ?? defaultPort;

  // Login form state (inline editable before connecting)
  const [username, setUsername] = useState(cfg?.username ?? "");
  const [domain, setDomain] = useState(cfg?.rdpDomain ?? "");
  const [password, setPassword] = useState(cfg?.password ?? "");
  const [showPassword, setShowPassword] = useState(false);
  const [resolution, setResolution] = useState(cfg?.rdpResolution ?? "dynamic");
  const [autoSync, setAutoSync] = useState(cfg?.clipboardSync ?? false);
  const [viewOnly, setViewOnly] = useState(cfg?.vncViewOnly ?? false);

  // Embedded viewer lifecycle state
  const [phase, setPhase] = useState<ViewerPhase>("login");
  const [statusMessage, setStatusMessage] = useState<string>("");
  const [viewerError, setViewerError] = useState<string | null>(null);
  const [certPrompt, setCertPrompt] = useState<RemoteCertPromptEvent | null>(null);
  const [certMismatch, setCertMismatch] = useState<RemoteCertMismatchEvent | null>(null);
  const [remoteDims, setRemoteDims] = useState<{ width: number; height: number }>({
    width: 1280,
    height: 800,
  });

  // Viewer toolbar UI state
  const [fitMode, setFitMode] = useState<"fit" | "1:1">("fit");
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [activeMenu, setActiveMenu] = useState<ToolbarMenu>(null);
  const [typeDraft, setTypeDraft] = useState("");
  const [clipDraft, setClipDraft] = useState("");

  // Diagnostics & external client fallback state
  const [probing, setProbing] = useState(false);
  const [probeResult, setProbeResult] = useState<RemoteProbeResultDto | null>(null);
  const [probeError, setProbeError] = useState<string | null>(null);
  const [commandPreview, setCommandPreview] = useState<string>("");
  const [launchFeedback, setLaunchFeedback] = useState<{ ok: boolean; text: string } | null>(null);
  const [clientStatus, setClientStatus] = useState<RemoteClientStatusDto | null>(null);
  const [x11Env, setX11Env] = useState<X11EnvDto | null>(null);

  const rootRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const ctxRef = useRef<CanvasRenderingContext2D | null>(null);
  const pendingOpsRef = useRef<PendingCanvasOp[]>([]);
  const remoteDimsRef = useRef<{ width: number; height: number }>({ width: 1280, height: 800 });
  const rafIdRef = useRef<number | null>(null);
  const lastMoveSentRef = useRef<number>(0);
  const lastSyncedLocalClipRef = useRef<string>("");
  const phaseRef = useRef<ViewerPhase>("login");
  const autoSyncRef = useRef<boolean>(autoSync);

  const getCanvasCtx = (canvas: HTMLCanvasElement): CanvasRenderingContext2D | null => {
    if (ctxRef.current && ctxRef.current.canvas === canvas) {
      return ctxRef.current;
    }
    const next = canvas.getContext("2d");
    ctxRef.current = next;
    return next;
  };

  const paintFrame = (canvas: HTMLCanvasElement, ev: RemoteFrameEvent) => {
    if (ev.width === 0 || ev.height === 0) return;
    const ctx = getCanvasCtx(canvas);
    if (!ctx) return;
    try {
      const rgba = decodeBase64ToRgba(ev.rgba_b64);
      if (rgba.length === ev.width * ev.height * 4) {
        ctx.putImageData(new ImageData(rgba, ev.width, ev.height), ev.x, ev.y);
      }
    } catch {
      // Ignore malformed partial frame
    }
  };

  const paintCopy = (canvas: HTMLCanvasElement, ev: RemoteFrameCopyEvent) => {
    if (ev.width === 0 || ev.height === 0) return;
    const ctx = getCanvasCtx(canvas);
    if (!ctx) return;
    ctx.drawImage(
      canvas,
      ev.src_x,
      ev.src_y,
      ev.width,
      ev.height,
      ev.dst_x,
      ev.dst_y,
      ev.width,
      ev.height
    );
  };

  const flushQueuedFrames = () => {
    rafIdRef.current = null;
    const canvas = canvasRef.current;
    if (!canvas || pendingOpsRef.current.length === 0) return;
    // Wait until React commits the negotiated canvas dimensions so frames aren't wiped by resize
    if (
      canvas.width !== remoteDimsRef.current.width ||
      canvas.height !== remoteDimsRef.current.height
    ) {
      return;
    }
    const queued = pendingOpsRef.current.splice(0);
    for (const op of queued) {
      if (op.kind === "frame") {
        paintFrame(canvas, op.ev);
      } else {
        paintCopy(canvas, op.ev);
      }
    }
  };

  const scheduleFrameFlush = () => {
    if (rafIdRef.current !== null) return;
    rafIdRef.current = window.requestAnimationFrame(flushQueuedFrames);
  };

  useEffect(() => {
    phaseRef.current = phase;
    remoteDimsRef.current = remoteDims;
    ctxRef.current = null;
    if (phase === "connected" && canvasRef.current && pendingOpsRef.current.length > 0) {
      flushQueuedFrames();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [phase, remoteDims.width, remoteDims.height]);

  useEffect(() => {
    autoSyncRef.current = autoSync;
  }, [autoSync]);

  // Clear any transient plaintext password whenever the Vault locks
  useEffect(() => {
    if (!vaultUnlocked) {
      setPassword("");
      setShowPassword(false);
    }
  }, [vaultUnlocked]);

  // Sync login defaults when edited from Edit Session modal; consume & scrub transient tab password once
  useEffect(() => {
    setUsername(cfg?.username ?? "");
    setDomain(cfg?.rdpDomain ?? "");
    if (cfg?.password) {
      setPassword(cfg.password);
      onScrubPassword?.(tab.id);
    }
    setResolution(cfg?.rdpResolution ?? "dynamic");
    setAutoSync(cfg?.clipboardSync ?? false);
    setViewOnly(cfg?.vncViewOnly ?? false);
  }, [
    tab.id,
    onScrubPassword,
    cfg?.id,
    cfg?.username,
    cfg?.rdpDomain,
    cfg?.password,
    cfg?.rdpResolution,
    cfg?.clipboardSync,
    cfg?.vncViewOnly,
  ]);

  const buildLaunchPayload = (dryRun: boolean) => ({
    protocol,
    host: cfg?.host,
    port,
    username: username || cfg?.username,
    domain: domain || cfg?.rdpDomain,
    resolution: protocol === "xdmcp" ? cfg?.xdmcpResolution : resolution,
    fullscreen: cfg?.rdpFullscreen ?? false,
    view_only: viewOnly,
    xdmcp_mode: cfg?.xdmcpMode ?? "query",
    xdmcp_display: cfg?.xdmcpDisplay ?? ":1",
    dry_run: dryRun,
  });

  const runProbe = async () => {
    if (!isTauriRuntime()) {
      setProbeError("Native Tauri runtime required.");
      onStatusChange(tab.id, "disconnected");
      return;
    }
    setProbing(true);
    setProbeError(null);
    if (phaseRef.current === "login") {
      onStatusChange(tab.id, "connecting");
    }
    try {
      const res = await rusttermIpc.probeRemoteDesktop({
        protocol,
        host: cfg?.host,
        port,
        xdmcpMode: cfg?.xdmcpMode ?? "query",
        timeoutMs: 3500,
      });
      setProbeResult(res);
      if (phaseRef.current === "login") {
        onStatusChange(tab.id, res.reachable ? "connected" : "disconnected");
      }
    } catch (err) {
      setProbeResult(null);
      setProbeError(String(err));
      if (phaseRef.current === "login") {
        onStatusChange(tab.id, "disconnected");
      }
    } finally {
      setProbing(false);
    }
  };

  useEffect(() => {
    if (!isTauriRuntime()) return;
    rusttermIpc
      .detectRemoteClient(protocol)
      .then(setClientStatus)
      .catch(() => {});
    rusttermIpc
      .launchRemoteDesktop(buildLaunchPayload(true))
      .then((res) => setCommandPreview(res.command_preview))
      .catch(() => {});
    if (protocol === "xdmcp") {
      rusttermIpc.detectX11().then(setX11Env).catch(() => {});
    }
    runProbe();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab.id, cfg?.host, port, cfg?.xdmcpMode, cfg?.rdpFullscreen]);

  // Subscribe to embedded RDP/VNC backend events for this tab
  useEffect(() => {
    if (!isTauriRuntime() || !supportsEmbedded) return;
    let cancelled = false;
    const cleanups: Array<() => void> = [];

    const sub = (promise: Promise<() => void>, label?: string) => {
      promise
        .then((u) => (cancelled ? u() : cleanups.push(u)))
        .catch(() => {
          if (label) {
            setViewerError(`Failed to attach ${label} listener`);
          }
        });
    };

    sub(
      rusttermIpc.onRemoteStatus((ev) => {
        if (cancelled || ev.tab_id !== tab.id) return;
        setStatusMessage(ev.message);
      })
    );

    sub(
      rusttermIpc.onRemoteCertPrompt((ev) => {
        if (cancelled || ev.tab_id !== tab.id) return;
        setCertPrompt(ev);
        setCertMismatch(null);
        setViewerError(null);
        setPhase("login");
        onStatusChange(tab.id, "disconnected");
      })
    );

    sub(
      rusttermIpc.onRemoteCertMismatch((ev) => {
        if (cancelled || ev.tab_id !== tab.id) return;
        setCertMismatch(ev);
        setCertPrompt(null);
        setViewerError(null);
        setPhase("login");
        onStatusChange(tab.id, "disconnected");
      })
    );

    sub(
      rusttermIpc.onRemoteConnected((ev) => {
        if (cancelled || ev.tab_id !== tab.id) return;
        remoteDimsRef.current = { width: ev.width, height: ev.height };
        setRemoteDims({ width: ev.width, height: ev.height });
        setCertPrompt(null);
        setCertMismatch(null);
        setViewerError(null);
        setStatusMessage("");
        setPhase("connected");
        onStatusChange(tab.id, "connected");
        onNotify(`Connected inside tab to ${cfg?.name ?? tab.title} (${ev.width}x${ev.height})`);
        window.setTimeout(() => canvasRef.current?.focus(), 60);
      })
    );

    sub(
      rusttermIpc.onRemoteResized((ev) => {
        if (cancelled || ev.tab_id !== tab.id) return;
        remoteDimsRef.current = { width: ev.width, height: ev.height };
        setRemoteDims({ width: ev.width, height: ev.height });
      })
    );

    sub(
      rusttermIpc.onRemoteFrame((ev) => {
        if (cancelled || ev.tab_id !== tab.id) return;
        const dims = remoteDimsRef.current;
        const isFullFrame =
          ev.x === 0 &&
          ev.y === 0 &&
          dims.width > 0 &&
          dims.height > 0 &&
          ev.width >= dims.width &&
          ev.height >= dims.height;
        if (isFullFrame) {
          // A full-screen frame cleanly supersedes all older pending dirty rects
          pendingOpsRef.current = [{ kind: "frame", ev }];
        } else {
          if (pendingOpsRef.current.length >= MAX_PENDING_CANVAS_OPS) {
            pendingOpsRef.current.shift();
          }
          pendingOpsRef.current.push({ kind: "frame", ev });
        }
        if (canvasRef.current) {
          scheduleFrameFlush();
        }
      })
    );

    sub(
      rusttermIpc.onRemoteFrameCopy((ev) => {
        if (cancelled || ev.tab_id !== tab.id) return;
        if (ev.width === 0 || ev.height === 0) return;
        if (pendingOpsRef.current.length >= MAX_PENDING_CANVAS_OPS) {
          pendingOpsRef.current.shift();
        }
        pendingOpsRef.current.push({ kind: "copy", ev });
        if (canvasRef.current) {
          scheduleFrameFlush();
        }
      })
    );

    sub(
      rusttermIpc.onRemoteError((ev) => {
        if (cancelled || ev.tab_id !== tab.id) return;
        setViewerError(ev.message);
        setStatusMessage("");
        onNotify(`${protocol.toUpperCase()} viewer: ${ev.message}`);
      })
    );

    sub(
      rusttermIpc.onRemoteDisconnected((ev) => {
        if (cancelled || ev.tab_id !== tab.id) return;
        pendingOpsRef.current = [];
        if (rafIdRef.current !== null) {
          window.cancelAnimationFrame(rafIdRef.current);
          rafIdRef.current = null;
        }
        setPhase("login");
        setPassword("");
        setShowPassword(false);
        onScrubPassword?.(tab.id);
        setActiveMenu(null);
        setStatusMessage("");
        onStatusChange(tab.id, "disconnected");
      })
    );

    const onFsChange = () => {
      setIsFullscreen(Boolean(document.fullscreenElement));
    };
    document.addEventListener("fullscreenchange", onFsChange);

    return () => {
      cancelled = true;
      if (rafIdRef.current !== null) {
        window.cancelAnimationFrame(rafIdRef.current);
        rafIdRef.current = null;
      }
      ctxRef.current = null;
      document.removeEventListener("fullscreenchange", onFsChange);
      for (const fn of cleanups) fn();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab.id, supportsEmbedded]);

  const connectEmbedded = async (trustCertSha256?: string) => {
    if (!isTauriRuntime() || !supportsEmbedded) return;
    if (!cfg?.host) {
      setViewerError("Remote host address is required.");
      return;
    }
    if (protocol === "rdp" && !username.trim()) {
      setViewerError("RDP username is required to sign in.");
      return;
    }

    setViewerError(null);
    setCertPrompt(null);
    setCertMismatch(null);
    setLaunchFeedback(null);
    pendingOpsRef.current = [];
    setPhase("connecting");
    setStatusMessage(`Connecting to ${cfg.host}:${port}...`);
    onStatusChange(tab.id, "connecting");

    const sourceLabel = `${cfg.name} (${protocol.toUpperCase()})`;
    try {
      if (protocol === "rdp") {
        const dims = parseResolution(resolution, rootRef.current);
        setRemoteDims(dims);
        await rusttermIpc.openRdpViewer({
          tab_id: tab.id,
          host: cfg.host,
          port,
          username: username.trim(),
          password: password || undefined,
          domain: domain.trim() || undefined,
          width: dims.width,
          height: dims.height,
          saved_session_id: cfg.id,
          source_label: sourceLabel,
          auto_sync_clipboard: autoSync,
          trust_cert_sha256: trustCertSha256,
        });
      } else {
        await rusttermIpc.openVncViewer({
          tab_id: tab.id,
          host: cfg.host,
          port,
          password: password || undefined,
          saved_session_id: cfg.id,
          source_label: sourceLabel,
          auto_sync_clipboard: autoSync,
        });
      }
      // Scrub transient plaintext password from React & parent tab state once dispatched to native backend
      setPassword("");
      setShowPassword(false);
      onScrubPassword?.(tab.id);
    } catch (err) {
      setPhase("login");
      setStatusMessage("");
      setViewerError(String(err));
      onStatusChange(tab.id, "disconnected");
    }
  };

  const handleDisconnect = async () => {
    setActiveMenu(null);
    if (isTauriRuntime()) {
      await rusttermIpc.remoteViewerDisconnect(tab.id).catch(() => {});
    }
    setPhase("login");
    setPassword("");
    setShowPassword(false);
    onScrubPassword?.(tab.id);
    setStatusMessage("");
    onStatusChange(tab.id, "disconnected");
  };

  const handleExternalLaunch = async () => {
    if (!isTauriRuntime()) return;
    setLaunchFeedback(null);
    try {
      const res = await rusttermIpc.launchRemoteDesktop(buildLaunchPayload(false));
      setCommandPreview(res.command_preview);
      setLaunchFeedback({ ok: true, text: res.message });
      onNotify(res.message);
    } catch (err) {
      const msg = String(err);
      setLaunchFeedback({ ok: false, text: msg });
      onNotify(msg);
    }
  };

  // --- Interactive Canvas Input Handlers ---

  const toRemoteCoords = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const canvas = canvasRef.current;
    if (!canvas) return { x: 0, y: 0 };
    const rect = canvas.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return { x: 0, y: 0 };
    const scaleX = canvas.width / rect.width;
    const scaleY = canvas.height / rect.height;
    return {
      x: Math.max(0, Math.min(canvas.width - 1, Math.round((e.clientX - rect.left) * scaleX))),
      y: Math.max(0, Math.min(canvas.height - 1, Math.round((e.clientY - rect.top) * scaleY))),
    };
  };

  const syncLocalClipboardIfChanged = async () => {
    if (!autoSyncRef.current || !isTauriRuntime() || phaseRef.current !== "connected") return;
    try {
      const text = await navigator.clipboard.readText();
      if (text && text !== lastSyncedLocalClipRef.current) {
        lastSyncedLocalClipRef.current = text;
        await rusttermIpc.remoteViewerClipboardPush({
          tabId: tab.id,
          text,
          broadcastAll: false,
        });
        onRecordClipboard("Local OS", text);
      }
    } catch {
      // Clipboard read permission may be unavailable when unfocused
    }
  };

  const handleCanvasMouseMove = (e: React.MouseEvent<HTMLCanvasElement>) => {
    if (viewOnly || phase !== "connected") return;
    const now = performance.now();
    if (now - lastMoveSentRef.current < 14) return;
    lastMoveSentRef.current = now;
    const { x, y } = toRemoteCoords(e);
    rusttermIpc.remoteViewerMouse({ tabId: tab.id, kind: "move", x, y }).catch(() => {});
  };

  const handleCanvasMouseDown = (e: React.MouseEvent<HTMLCanvasElement>) => {
    setActiveMenu(null);
    canvasRef.current?.focus();
    if (viewOnly || phase !== "connected") return;
    e.preventDefault();
    const { x, y } = toRemoteCoords(e);
    rusttermIpc
      .remoteViewerMouse({
        tabId: tab.id,
        kind: "down",
        x,
        y,
        button: mapMouseButton(e.button),
      })
      .catch(() => {});
  };

  const handleCanvasMouseUp = (e: React.MouseEvent<HTMLCanvasElement>) => {
    if (viewOnly || phase !== "connected") return;
    e.preventDefault();
    const { x, y } = toRemoteCoords(e);
    rusttermIpc
      .remoteViewerMouse({
        tabId: tab.id,
        kind: "up",
        x,
        y,
        button: mapMouseButton(e.button),
      })
      .catch(() => {});
  };

  const handleCanvasWheel = (e: React.WheelEvent<HTMLCanvasElement>) => {
    if (viewOnly || phase !== "connected") return;
    e.preventDefault();
    const { x, y } = toRemoteCoords(e);
    rusttermIpc
      .remoteViewerMouse({
        tabId: tab.id,
        kind: "scroll",
        x,
        y,
        deltaX: e.deltaX,
        deltaY: e.deltaY,
      })
      .catch(() => {});
  };

  const handleCanvasKeyDown = (e: React.KeyboardEvent<HTMLCanvasElement>) => {
    if (viewOnly || phase !== "connected") return;
    e.preventDefault();
    e.stopPropagation();
    // Pre-sync local OS clipboard before Ctrl+V / Cmd+V arrives on remote host
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "v") {
      void syncLocalClipboardIfChanged();
    }
    rusttermIpc.remoteViewerKey(tab.id, e.code, e.key, true).catch(() => {});
  };

  const handleCanvasKeyUp = (e: React.KeyboardEvent<HTMLCanvasElement>) => {
    if (viewOnly || phase !== "connected") return;
    e.preventDefault();
    e.stopPropagation();
    rusttermIpc.remoteViewerKey(tab.id, e.code, e.key, false).catch(() => {});
  };

  // --- Toolbar Tool Actions ---

  const sendSpecialCombo = async (combo: string, label: string) => {
    setActiveMenu(null);
    if (viewOnly) {
      onNotify("View-Only mode is enabled — unlock input to send keys");
      return;
    }
    try {
      await rusttermIpc.remoteViewerSpecialKey(tab.id, combo);
      onNotify(`Sent ${label} to ${cfg?.name ?? tab.title}`);
      canvasRef.current?.focus();
    } catch (err) {
      onNotify(`Key combo failed: ${String(err)}`);
    }
  };

  const sendReleaseModifiers = async () => {
    setActiveMenu(null);
    await rusttermIpc.remoteViewerReleaseModifiers(tab.id).catch(() => {});
    onNotify("Released all modifier keys (Ctrl / Alt / Shift / Win)");
    canvasRef.current?.focus();
  };

  const handleTypeText = async (text: string) => {
    if (!text) return;
    if (viewOnly) {
      onNotify("View-Only mode is enabled — unlock input to type text");
      return;
    }
    try {
      await rusttermIpc.remoteViewerTypeText(tab.id, text);
      setActiveMenu(null);
      onNotify(`Typed ${text.length} character${text.length === 1 ? "" : "s"} into remote screen`);
      canvasRef.current?.focus();
    } catch (err) {
      onNotify(`Type text failed: ${String(err)}`);
    }
  };

  const handleTypeLocalClipboard = async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (!text) {
        onNotify("Local clipboard is empty");
        return;
      }
      onRecordClipboard("Local OS", text);
      await handleTypeText(text);
    } catch {
      onNotify("Could not read local OS clipboard — paste into the Type Text box instead");
    }
  };

  const handlePushClipboard = async (text: string, broadcastAll: boolean, sourceLabel?: string) => {
    if (!text) return;
    try {
      const targets = await rusttermIpc.remoteViewerClipboardPush({
        tabId: tab.id,
        text,
        broadcastAll,
      });
      lastSyncedLocalClipRef.current = text;
      if (sourceLabel) {
        onRecordClipboard(sourceLabel, text);
      }
      if (broadcastAll) {
        onNotify(
          `Synced clipboard to ${targets.length} open remote tab${targets.length === 1 ? "" : "s"}`
        );
      } else {
        onNotify(`Pushed clipboard to ${cfg?.name ?? tab.title}`);
      }
    } catch (err) {
      onNotify(`Clipboard sync failed: ${String(err)}`);
    }
  };

  const handlePullLocalClipboard = async (broadcastAll: boolean) => {
    try {
      const text = await navigator.clipboard.readText();
      if (!text) {
        onNotify("Local OS clipboard is empty");
        return;
      }
      await handlePushClipboard(text, broadcastAll, "Local OS");
    } catch {
      onNotify("Could not read local OS clipboard — use the text field below to send manually");
    }
  };

  const handleToggleAutoSync = async (next: boolean) => {
    setAutoSync(next);
    if (isTauriRuntime() && phase === "connected") {
      await rusttermIpc.remoteViewerSetAutoSync(tab.id, next).catch(() => {});
    }
    onNotify(
      next
        ? "Cross-Remote Clipboard Auto-Sync ON"
        : "Cross-Remote Clipboard Auto-Sync OFF for this tab"
    );
  };

  const handleScreenshot = () => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    try {
      const url = canvas.toDataURL("image/png");
      const a = document.createElement("a");
      const safeName = (cfg?.name ?? protocol).replace(/[^a-zA-Z0-9_-]/g, "_");
      a.href = url;
      a.download = `rustterm-${safeName}-${Date.now()}.png`;
      a.click();
      onNotify(`Saved PNG screenshot (${canvas.width}x${canvas.height})`);
    } catch (err) {
      onNotify(`Screenshot failed: ${String(err)}`);
    }
  };

  const handleToggleFullscreen = () => {
    const el = rootRef.current;
    if (!el) return;
    if (document.fullscreenElement) {
      document.exitFullscreen().catch(() => {});
    } else {
      el.requestFullscreen?.().catch(() => {});
    }
  };

  // =========================================================================
  // STAGE B: LIVE EMBEDDED CANVAS VIEWER (RDP & VNC)
  // =========================================================================
  if (supportsEmbedded && phase === "connected") {
    return (
      <div ref={rootRef} className="protocol-view remote-live-shell">
        <div className="remote-viewer-toolbar">
          <div className="remote-tb-group">
            <span className="dot green" />
            <span className="remote-tb-title">{cfg?.name ?? tab.title}</span>
            <span className={`proto-badge ${protocol}`}>{protocol.toUpperCase()}</span>
            <span className="remote-tb-meta mono">
              {remoteDims.width}×{remoteDims.height}
            </span>
            {viewOnly && <span className="remote-tb-pill warn">VIEW-ONLY</span>}
          </div>

          <div className="remote-tb-group">
            <button
              className="remote-tb-btn accent"
              onClick={() => sendSpecialCombo("ctrl_alt_del", "Ctrl+Alt+Del")}
              title="Send Ctrl+Alt+Del to remote host"
            >
              <Keyboard size={12} /> Ctrl+Alt+Del
            </button>

            <div className="remote-menu-anchor">
              <button
                className={`remote-tb-btn ${activeMenu === "keys" ? "active" : ""}`}
                onClick={() => setActiveMenu(activeMenu === "keys" ? null : "keys")}
              >
                Special Keys <ChevronDown size={11} />
              </button>
              {activeMenu === "keys" && (
                <div className="remote-popover" style={{ width: 230 }}>
                  <div className="remote-popover-title">Remote Shortcuts</div>
                  {SPECIAL_KEY_ITEMS.map((item) => (
                    <button
                      key={item.id}
                      className="remote-popover-row"
                      onClick={() => sendSpecialCombo(item.id, item.label)}
                    >
                      <span className="mono" style={{ fontWeight: 600 }}>
                        {item.label}
                      </span>
                      <span style={{ fontSize: 10, color: "var(--text-muted)" }}>
                        {item.hint}
                      </span>
                    </button>
                  ))}
                  <div className="remote-popover-sep" />
                  <button className="remote-popover-row" onClick={sendReleaseModifiers}>
                    <span style={{ color: "var(--status-yellow)", fontWeight: 600 }}>
                      Release Stuck Modifiers
                    </span>
                    <span style={{ fontSize: 10, color: "var(--text-muted)" }}>Reset</span>
                  </button>
                </div>
              )}
            </div>

            <div className="remote-menu-anchor">
              <button
                className={`remote-tb-btn ${activeMenu === "type" ? "active" : ""}`}
                onClick={() => setActiveMenu(activeMenu === "type" ? null : "type")}
                title="Type text as real keystrokes (works on lock screens & console)"
              >
                <ClipboardPaste size={12} /> Type Text <ChevronDown size={11} />
              </button>
              {activeMenu === "type" && (
                <div className="remote-popover" style={{ width: 300 }}>
                  <div className="remote-popover-title">Type Text as Keystrokes</div>
                  <div style={{ fontSize: 11, color: "var(--text-muted)", marginBottom: 8 }}>
                    Sends keystrokes directly — works on Windows login screens and hosts with
                    clipboard disabled.
                  </div>
                  <button
                    className="btn btn-primary"
                    style={{ width: "100%", padding: "6px 10px", fontSize: 11, marginBottom: 8 }}
                    onClick={handleTypeLocalClipboard}
                  >
                    <ClipboardPaste size={12} /> Type Local Clipboard Now
                  </button>
                  <textarea
                    className="form-textarea mono"
                    rows={3}
                    value={typeDraft}
                    onChange={(e) => setTypeDraft(e.target.value)}
                    style={{ fontSize: 11, marginBottom: 8 }}
                  />
                  <div style={{ display: "flex", justifyContent: "flex-end", gap: 6 }}>
                    <button
                      className="btn btn-secondary"
                      style={{ padding: "5px 10px", fontSize: 11 }}
                      onClick={() => setTypeDraft("")}
                    >
                      Clear
                    </button>
                    <button
                      className="btn btn-primary"
                      style={{ padding: "5px 10px", fontSize: 11 }}
                      disabled={!typeDraft}
                      onClick={() => {
                        void handleTypeText(typeDraft);
                        setTypeDraft("");
                      }}
                    >
                      <Send size={11} /> Send Keystrokes
                    </button>
                  </div>
                </div>
              )}
            </div>

            <div className="remote-menu-anchor">
              <button
                className={`remote-tb-btn ${activeMenu === "clipboard" ? "active" : ""}`}
                onClick={() => setActiveMenu(activeMenu === "clipboard" ? null : "clipboard")}
                title="Cross-Remote Clipboard Hub"
              >
                <Clipboard size={12} />
                <span>Clipboard Hub</span>
                <span className={`dot ${autoSync ? "green" : "yellow"}`} />
                {clipboardHistory.length > 0 && (
                  <span className="remote-count-chip">{clipboardHistory.length}</span>
                )}
                <ChevronDown size={11} />
              </button>
              {activeMenu === "clipboard" && (
                <div className="remote-popover" style={{ width: 350, right: 0, left: "auto" }}>
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      marginBottom: 8,
                    }}
                  >
                    <span className="remote-popover-title" style={{ marginBottom: 0 }}>
                      Cross-Remote Clipboard Hub
                    </span>
                    <label
                      style={{
                        display: "inline-flex",
                        alignItems: "center",
                        gap: 6,
                        fontSize: 11,
                        color: autoSync ? "var(--status-green)" : "var(--text-muted)",
                        cursor: "pointer",
                      }}
                    >
                      <input
                        type="checkbox"
                        checked={autoSync}
                        onChange={(e) => handleToggleAutoSync(e.target.checked)}
                        style={{ accentColor: "#22c55e" }}
                      />
                      Auto-Sync
                    </label>
                  </div>

                  <div style={{ fontSize: 11, color: "var(--text-muted)", marginBottom: 8 }}>
                    Copy in one remote automatically syncs to your local OS and{" "}
                    <strong>{Math.max(0, openRemoteCount - 1)}</strong> other open remote tab
                    {openRemoteCount - 1 === 1 ? "" : "s"}.
                  </div>

                  <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 6, marginBottom: 10 }}>
                    <button
                      className="btn btn-secondary"
                      style={{ padding: "6px 8px", fontSize: 11 }}
                      onClick={() => handlePullLocalClipboard(false)}
                    >
                      Local → This Remote
                    </button>
                    <button
                      className="btn btn-primary"
                      style={{ padding: "6px 8px", fontSize: 11 }}
                      onClick={() => handlePullLocalClipboard(true)}
                    >
                      Local → All ({openRemoteCount})
                    </button>
                  </div>

                  <div style={{ display: "flex", gap: 6, marginBottom: 10 }}>
                    <input
                      className="form-input mono"
                      style={{ padding: "6px 8px", fontSize: 11 }}
                      value={clipDraft}
                      onChange={(e) => setClipDraft(e.target.value)}
                    />
                    <button
                      className="btn btn-secondary"
                      style={{ padding: "6px 9px", fontSize: 11, flexShrink: 0 }}
                      disabled={!clipDraft}
                      onClick={() => {
                        void handlePushClipboard(clipDraft, false, "Manual");
                        setClipDraft("");
                      }}
                    >
                      Send
                    </button>
                    <button
                      className="btn btn-primary"
                      style={{ padding: "6px 9px", fontSize: 11, flexShrink: 0 }}
                      disabled={!clipDraft}
                      onClick={() => {
                        void handlePushClipboard(clipDraft, true, "Broadcast");
                        setClipDraft("");
                      }}
                    >
                      All
                    </button>
                  </div>

                  <div className="remote-popover-title">Recent Synced Snippets</div>
                  {clipboardHistory.length === 0 ? (
                    <div style={{ fontSize: 11, color: "var(--text-muted)", padding: "8px 0" }}>
                      No synced clipboard items yet. Copy text inside any RDP/VNC tab or pull
                      from your local OS clipboard.
                    </div>
                  ) : (
                    <div className="remote-clip-list">
                      {clipboardHistory.map((item) => (
                        <div key={item.id} className="remote-clip-item">
                          <div className="remote-clip-meta">
                            <span className="remote-clip-source">{item.source}</span>
                            <div style={{ display: "flex", gap: 4 }}>
                              <button
                                className="remote-mini-btn"
                                onClick={() => handlePushClipboard(item.text, false)}
                                title="Push to this remote clipboard"
                              >
                                Push
                              </button>
                              <button
                                className="remote-mini-btn accent"
                                onClick={() => handlePushClipboard(item.text, true)}
                                title="Sync to all open remote tabs"
                              >
                                All
                              </button>
                              <button
                                className="remote-mini-btn"
                                onClick={() => handleTypeText(item.text)}
                                title="Type into remote screen"
                              >
                                Type
                              </button>
                              <button
                                className="remote-mini-btn"
                                onClick={() => onCopyText("Clipboard snippet", item.text)}
                                title="Copy to local OS clipboard"
                              >
                                <Copy size={10} />
                              </button>
                            </div>
                          </div>
                          <div className="remote-clip-preview mono">{item.text}</div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>

          <div className="remote-tb-group">
            <button
              className="remote-tb-btn"
              onClick={() => setFitMode((m) => (m === "fit" ? "1:1" : "fit"))}
              title="Toggle Fit-to-Window vs 1:1 native pixels"
            >
              {fitMode === "fit" ? "Fit" : "1:1"}
            </button>
            <button
              className={`remote-tb-btn ${viewOnly ? "warn" : ""}`}
              onClick={() => setViewOnly((v) => !v)}
              title={viewOnly ? "Unlock remote keyboard & mouse" : "Lock remote input (View-Only)"}
            >
              {viewOnly ? <Lock size={12} /> : <Unlock size={12} />}
            </button>
            <button
              className="remote-tb-btn"
              onClick={handleScreenshot}
              title="Download PNG screenshot of live remote screen"
            >
              <Camera size={12} />
            </button>
            <button
              className="remote-tb-btn"
              onClick={handleToggleFullscreen}
              title="Toggle Fullscreen"
            >
              {isFullscreen ? <Minimize2 size={12} /> : <Maximize2 size={12} />}
            </button>
            <button
              className="remote-tb-btn"
              onClick={() => connectEmbedded()}
              title="Reconnect embedded viewer"
            >
              <RefreshCw size={12} />
            </button>
            <button
              className="remote-tb-btn danger"
              onClick={handleDisconnect}
              title="Disconnect session"
            >
              <Power size={12} />
            </button>
          </div>
        </div>

        <div
          className={`remote-canvas-viewport mode-${fitMode === "fit" ? "fit" : "native"}`}
          onClick={() => setActiveMenu(null)}
        >
          <canvas
            ref={canvasRef}
            width={remoteDims.width}
            height={remoteDims.height}
            tabIndex={0}
            className={`remote-canvas mode-${fitMode === "fit" ? "fit" : "native"} ${viewOnly ? "view-only" : ""}`}
            onMouseMove={handleCanvasMouseMove}
            onMouseDown={handleCanvasMouseDown}
            onMouseUp={handleCanvasMouseUp}
            onWheel={handleCanvasWheel}
            onContextMenu={(e) => e.preventDefault()}
            onKeyDown={handleCanvasKeyDown}
            onKeyUp={handleCanvasKeyUp}
            onBlur={() => {
              if (phaseRef.current === "connected") {
                rusttermIpc.remoteViewerReleaseModifiers(tab.id).catch(() => {});
              }
            }}
          />
        </div>
      </div>
    );
  }

  // =========================================================================
  // STAGE A: POLISHED LOGIN & PRE-CONNECT COCKPIT (RDP / VNC / XDMCP)
  // =========================================================================
  return (
    <div ref={rootRef} className="protocol-view remote-login-stage">
      {/* Header Banner */}
      <div className="rdp-login-header">
        <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
          <div className={`rdp-icon-box proto-${protocol}`}>
            <Monitor
              size={22}
              color={
                protocol === "rdp"
                  ? "#f97316"
                  : protocol === "vnc"
                    ? "#38bdf8"
                    : "#a855f7"
              }
            />
          </div>
          <div>
            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <h2 style={{ fontSize: 17, fontWeight: 700, letterSpacing: "-0.01em" }}>
                {cfg?.name ?? tab.title}
              </h2>
              <span className={`proto-badge ${protocol}`}>{protocol.toUpperCase()}</span>
              {probing ? (
                <span className="remote-status-chip probing">Probing...</span>
              ) : probeResult?.reachable ? (
                <span className="remote-status-chip ok">
                  Reachable · {probeResult.rtt_ms}ms
                </span>
              ) : probeError ? (
                <span className="remote-status-chip warn">Probe Unreachable</span>
              ) : null}
            </div>
            <div className="mono" style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 3 }}>
              {protocol === "xdmcp" && (cfg?.xdmcpMode ?? "query") === "broadcast"
                ? `UDP Broadcast :${port} · Local Display ${cfg?.xdmcpDisplay ?? ":1"}`
                : `${username ? `${username}@` : ""}${cfg?.host ?? ""}:${port}`}
            </div>
          </div>
        </div>

        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <button className="btn btn-secondary" onClick={runProbe} disabled={probing}>
            <RefreshCw size={13} /> {probing ? "Probing..." : "Test Host"}
          </button>
          {cfg && (
            <button className="btn btn-secondary" onClick={() => onEditSession(cfg)}>
              <Pencil size={13} /> Edit Session
            </button>
          )}
        </div>
      </div>

      {/* RDP TLS TOFU Certificate Verification Prompt */}
      {certPrompt && (
        <div className="remote-cert-card tofu">
          <div style={{ display: "flex", alignItems: "flex-start", gap: 12 }}>
            <ShieldCheck size={20} color="#38bdf8" style={{ flexShrink: 0, marginTop: 2 }} />
            <div style={{ flex: 1 }}>
              <div style={{ fontSize: 13, fontWeight: 700, color: "var(--text-primary)" }}>
                Verify RDP TLS Server Certificate ({certPrompt.host_port})
              </div>
              <div style={{ fontSize: 11, color: "var(--text-secondary)", marginTop: 3 }}>
                First-time connection to this RDP host. Verify the SHA-256 fingerprint below and
                trust to pin it in your local SQLite known_hosts store.
              </div>
              <div className="remote-fingerprint-box mono">{certPrompt.fingerprint}</div>
              <div style={{ display: "flex", gap: 8, marginTop: 10 }}>
                <button
                  className="btn btn-primary"
                  onClick={() => connectEmbedded(certPrompt.sha256_hex)}
                >
                  <ShieldCheck size={13} /> Trust Certificate &amp; Connect
                </button>
                <button className="btn btn-secondary" onClick={() => setCertPrompt(null)}>
                  Cancel
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* RDP TLS Certificate Mismatch Alert */}
      {certMismatch && (
        <div className="remote-cert-card mismatch">
          <div style={{ display: "flex", alignItems: "flex-start", gap: 12 }}>
            <ShieldAlert size={20} color="#ef4444" style={{ flexShrink: 0, marginTop: 2 }} />
            <div style={{ flex: 1 }}>
              <div style={{ fontSize: 13, fontWeight: 700, color: "var(--status-red)" }}>
                RDP TLS Certificate Changed ({certMismatch.host_port})
              </div>
              <div style={{ fontSize: 11, color: "var(--text-secondary)", marginTop: 3 }}>
                The server presented a different TLS certificate than the one pinned previously.
                This may indicate certificate rotation or a man-in-the-middle attack.
              </div>
              <div className="remote-fingerprint-box mono">
                <div>Expected: {certMismatch.expected}</div>
                <div style={{ color: "var(--status-red)", marginTop: 4 }}>
                  Presented: {certMismatch.actual}
                </div>
              </div>
              <div style={{ display: "flex", gap: 8, marginTop: 10 }}>
                <button className="btn btn-secondary" onClick={() => setCertMismatch(null)}>
                  Cancel Connection
                </button>
                <button
                  className="btn btn-danger"
                  onClick={() => connectEmbedded(certMismatch.actual_sha256_hex)}
                >
                  Replace Pinned Certificate &amp; Connect
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Main 2-Column Login & Diagnostics Grid */}
      <div className="rdp-cockpit-grid">
        {/* LEFT COLUMN: Interactive Sign-In Form */}
        <form
          className="rdp-panel-card"
          onSubmit={(e) => {
            e.preventDefault();
            if (supportsEmbedded) {
              void connectEmbedded();
            } else {
              void handleExternalLaunch();
            }
          }}
        >
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <Plug size={14} color="#f97316" />
              <span style={{ fontSize: 13, fontWeight: 700 }}>
                {protocol === "rdp"
                  ? "RDP Credentials & Display"
                  : protocol === "vnc"
                    ? "VNC Authentication & Viewer"
                    : "XDMCP Display Launch"}
              </span>
            </div>
            {supportsEmbedded && (
              <span className="remote-embed-badge">
                <Sparkles size={11} /> Embedded Viewer Ready
              </span>
            )}
          </div>

          {protocol === "rdp" && (
            <>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
                <div className="form-field">
                  <label className="form-label">Username</label>
                  <input
                    className="form-input mono"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    required
                  />
                </div>
                <div className="form-field">
                  <label className="form-label">Domain (Optional)</label>
                  <input
                    className="form-input mono"
                    value={domain}
                    onChange={(e) => setDomain(e.target.value)}
                  />
                </div>
              </div>

              <div className="form-field">
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <label className="form-label">Password</label>
                  {cfg?.hasSecret && !password && (
                    <span className="remote-vault-pill">
                      <Lock size={10} /> Saved in Vault
                    </span>
                  )}
                </div>
                <div className="search-input-wrap" style={{ padding: "6px 10px" }}>
                  <input
                    type={showPassword ? "text" : "password"}
                    className="search-input mono"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((s) => !s)}
                    style={{ color: "var(--text-muted)" }}
                  >
                    {showPassword ? <EyeOff size={14} /> : <Eye size={14} />}
                  </button>
                </div>
              </div>

              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10, alignItems: "end" }}>
                <div className="form-field">
                  <label className="form-label">Display Resolution</label>
                  <select
                    className="form-select mono"
                    value={resolution}
                    onChange={(e) => setResolution(e.target.value)}
                  >
                    <option value="dynamic">Auto-Fit Tab Size</option>
                    <option value="1280x720">1280x720 (HD)</option>
                    <option value="1280x800">1280x800</option>
                    <option value="1440x900">1440x900</option>
                    <option value="1920x1080">1920x1080 (Full HD)</option>
                    <option value="2560x1440">2560x1440 (QHD)</option>
                  </select>
                </div>
                <label
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: 8,
                    fontSize: 12,
                    color: "var(--text-secondary)",
                    cursor: "pointer",
                    paddingBottom: 9,
                  }}
                >
                  <input
                    type="checkbox"
                    checked={autoSync}
                    onChange={(e) => setAutoSync(e.target.checked)}
                    style={{ accentColor: "#f97316" }}
                  />
                  <span>Auto-Sync Clipboard</span>
                </label>
              </div>
            </>
          )}

          {protocol === "vnc" && (
            <>
              <div className="form-field">
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <label className="form-label">VNC Password (blank if no password)</label>
                  {cfg?.hasSecret && !password && (
                    <span className="remote-vault-pill">
                      <Lock size={10} /> Saved in Vault
                    </span>
                  )}
                </div>
                <div className="search-input-wrap" style={{ padding: "6px 10px" }}>
                  <input
                    type={showPassword ? "text" : "password"}
                    className="search-input mono"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((s) => !s)}
                    style={{ color: "var(--text-muted)" }}
                  >
                    {showPassword ? <EyeOff size={14} /> : <Eye size={14} />}
                  </button>
                </div>
              </div>

              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                <label
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: 8,
                    fontSize: 12,
                    color: "var(--text-secondary)",
                    cursor: "pointer",
                  }}
                >
                  <input
                    type="checkbox"
                    checked={autoSync}
                    onChange={(e) => setAutoSync(e.target.checked)}
                    style={{ accentColor: "#f97316" }}
                  />
                  <span>Auto-Sync Clipboard (Local OS &amp; Across Open Remotes)</span>
                </label>
                <label
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: 8,
                    fontSize: 12,
                    color: "var(--text-secondary)",
                    cursor: "pointer",
                  }}
                >
                  <input
                    type="checkbox"
                    checked={viewOnly}
                    onChange={(e) => setViewOnly(e.target.checked)}
                    style={{ accentColor: "#f97316" }}
                  />
                  <span>Start in View-Only Mode (disable remote input)</span>
                </label>
              </div>
            </>
          )}

          {protocol === "xdmcp" && (
            <div className="mono" style={{ display: "flex", flexDirection: "column", gap: 6, fontSize: 12, color: "var(--text-secondary)" }}>
              <div>Mode: {(cfg?.xdmcpMode ?? "query").toUpperCase()}</div>
              <div>Local X Display: {cfg?.xdmcpDisplay || ":1"}</div>
              <div>Screen Size: {cfg?.xdmcpResolution || "1280x800"}</div>
              {x11Env && (
                <div style={{ marginTop: 4, display: "flex", alignItems: "center", gap: 8 }}>
                  <span className={`dot ${x11Env.available ? "green" : "yellow"}`} />
                  <span>
                    {x11Env.provider_hint} {x11Env.display ? `(DISPLAY=${x11Env.display})` : ""}
                  </span>
                </div>
              )}
            </div>
          )}

          {phase === "connecting" && statusMessage && (
            <div className="remote-inline-notice info mono">{statusMessage}</div>
          )}

          {viewerError && (
            <div className="remote-inline-notice error mono">{viewerError}</div>
          )}

          {launchFeedback && (
            <div
              className={`remote-inline-notice mono ${launchFeedback.ok ? "info" : "error"}`}
            >
              {launchFeedback.text}
            </div>
          )}

          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 4 }}>
            {supportsEmbedded ? (
              <>
                <button
                  type="submit"
                  className="btn btn-primary"
                  style={{ flex: 1 }}
                  disabled={phase === "connecting"}
                >
                  <Monitor size={14} />
                  {phase === "connecting"
                    ? "Connecting..."
                    : `Connect ${protocol.toUpperCase()} Inside Tab`}
                </button>
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={handleExternalLaunch}
                  title="Launch native OS client outside RTermus"
                >
                  <ExternalLink size={13} /> External Client
                </button>
              </>
            ) : (
              <button type="submit" className="btn btn-primary" style={{ flex: 1 }}>
                <ExternalLink size={14} /> Launch XDMCP Display
              </button>
            )}
          </div>
        </form>

        {/* RIGHT COLUMN: Live Protocol Probe & Viewer Capabilities */}
        <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <div className="rdp-panel-card">
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <Activity size={14} color="#38bdf8" />
              <span style={{ fontSize: 12, fontWeight: 700 }}>Live Protocol Probe</span>
            </div>

            {probing ? (
              <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                Running {protocol.toUpperCase()} handshake probe...
              </div>
            ) : probeResult ? (
              <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: 6,
                    color: "var(--status-green)",
                    fontSize: 12,
                    fontWeight: 600,
                  }}
                >
                  <ShieldCheck size={14} />
                  <span>{probeResult.summary}</span>
                </div>
                {probeResult.details.map((line, i) => (
                  <div key={i} className="mono" style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                    {line}
                  </div>
                ))}
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: 6,
                    color: "var(--status-yellow)",
                    fontSize: 12,
                    fontWeight: 600,
                  }}
                >
                  <ShieldAlert size={14} />
                  <span>Endpoint unreachable or handshake rejected</span>
                </div>
                {probeError && (
                  <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)", wordBreak: "break-word" }}>
                    {probeError}
                  </div>
                )}
              </div>
            )}
          </div>

          {supportsEmbedded && (
            <div className="rdp-panel-card">
              <span style={{ fontSize: 12, fontWeight: 700 }}>Built-in Remote Viewer Tools</span>
              <div className="remote-cap-grid">
                <span className="remote-cap-pill">Pure-Rust {protocol === "rdp" ? "TLS / NLA" : "RFB / ZRLE"}</span>
                <span className="remote-cap-pill">Cross-Remote Clipboard</span>
                <span className="remote-cap-pill">Ctrl+Alt+Del &amp; Win Keys</span>
                <span className="remote-cap-pill">Type-as-Keystrokes</span>
                <span className="remote-cap-pill">Fit / 1:1 &amp; View-Only</span>
                <span className="remote-cap-pill">PNG Screenshot</span>
              </div>
            </div>
          )}

          <div className="rdp-panel-card">
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
              <span style={{ fontSize: 12, fontWeight: 700 }}>External OS Client</span>
              {commandPreview && (
                <button
                  className="sftp-tool-btn"
                  style={{ flex: "none", padding: "3px 8px" }}
                  onClick={() => onCopyText("Client command", commandPreview)}
                >
                  <Copy size={11} /> Copy Command
                </button>
              )}
            </div>
            {clientStatus && (
              <div className="mono" style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                Detected:{" "}
                <span
                  style={{
                    color: clientStatus.installed ? "var(--status-green)" : "var(--status-yellow)",
                  }}
                >
                  {clientStatus.client_name}
                </span>
                {!clientStatus.installed && clientStatus.install_hint && (
                  <div style={{ marginTop: 6, display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <span style={{ color: "var(--text-muted)" }}>
                      Optional install: {clientStatus.install_hint}
                    </span>
                    <button
                      className="sftp-tool-btn"
                      style={{ flex: "none", padding: "2px 7px" }}
                      onClick={() => onCopyText("Install command", clientStatus.install_hint)}
                    >
                      <Copy size={10} /> Copy
                    </button>
                  </div>
                )}
              </div>
            )}
            {commandPreview && (
              <div className="remote-cmd-preview mono">{commandPreview}</div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

export const RemoteDesktopView = memo(RemoteDesktopViewImpl);
