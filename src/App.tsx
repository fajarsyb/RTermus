import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowLeftRight,
  FolderOpen,
  ListTree,
  Play,
  Plus,
  Server,
  Wrench,
  X,
} from "lucide-react";
import { ActionRibbon } from "./components/ActionRibbon";
import { LeftSidebar } from "./components/LeftSidebar";
import { MultiExecBar, type MultiExecTabStatus } from "./components/MultiExecBar";
import { TerminalView } from "./components/TerminalView";
import { isTauriRuntime, rusttermIpc, type AppSettingsDto, type SessionSummaryDto } from "./lib/ipc";
import {
  expandSnippetTokens,
  extractMacroVariables,
  normalizeKeyboardCombo,
} from "./lib/macros";

const FileBrowserView = lazy(() =>
  import("./components/FileBrowserView").then((m) => ({ default: m.FileBrowserView }))
);
const RemoteDesktopView = lazy(() =>
  import("./components/RemoteDesktopView").then((m) => ({ default: m.RemoteDesktopView }))
);
const HostKeyModal = lazy(() =>
  import("./components/Modals").then((m) => ({ default: m.HostKeyModal }))
);
const NewSessionModal = lazy(() =>
  import("./components/Modals").then((m) => ({ default: m.NewSessionModal }))
);
const RemoteEditorModal = lazy(() =>
  import("./components/Modals").then((m) => ({ default: m.RemoteEditorModal }))
);
const VaultUnlockModal = lazy(() =>
  import("./components/Modals").then((m) => ({ default: m.VaultUnlockModal }))
);
const MacroEditorModal = lazy(() =>
  import("./components/MacroEditorModal").then((m) => ({ default: m.MacroEditorModal }))
);
const MacroVarPromptModal = lazy(() =>
  import("./components/MacroEditorModal").then((m) => ({ default: m.MacroVarPromptModal }))
);
const SettingsModal = lazy(() =>
  import("./components/SettingsAndToolsModals").then((m) => ({ default: m.SettingsModal }))
);
const ToolsSuiteModal = lazy(() =>
  import("./components/SettingsAndToolsModals").then((m) => ({ default: m.ToolsSuiteModal }))
);
import type {
  AuthType,
  ClipboardHistoryItem,
  CommandSnippet,
  Folder,
  HostKeyModalState,
  LocalDaemon,
  MacroDefinition,
  MacroProgressEvent,
  MacroStep,
  Protocol,
  SessionConfig,
  SftpEntry,
  SidebarMode,
  SplitMode,
  TerminalTab,
  TunnelRule,
} from "./types/rustterm";

const BUILTIN_DAEMONS: LocalDaemon[] = [
  {
    id: "d-tftp",
    kind: "tftp",
    name: "TFTP Server",
    protocol: "UDP",
    port: 1069,
    rootDir: "~/rustterm/tftp-root",
    running: false,
    logs: [],
  },
  {
    id: "d-http",
    kind: "http",
    name: "HTTP Server",
    protocol: "TCP",
    port: 8080,
    rootDir: "~/rustterm/http-share",
    running: false,
    logs: [],
  },
  {
    id: "d-syslog",
    kind: "syslog",
    name: "Syslog Receiver",
    protocol: "UDP",
    port: 1514,
    rootDir: "~/rustterm/logs",
    running: false,
    logs: [],
  },
  {
    id: "d-ftp",
    kind: "ftp",
    name: "FTP Server",
    protocol: "TCP",
    port: 2121,
    rootDir: "~/rustterm/ftp-root",
    running: false,
    logs: [],
  },
];

const TERMINAL_PROTOCOLS: ReadonlySet<Protocol> = new Set([
  "local",
  "ssh",
  "telnet",
  "serial",
  "rsh",
]);

export function isTerminalProtocol(protocol: Protocol | undefined): boolean {
  return !!protocol && TERMINAL_PROTOCOLS.has(protocol);
}

const DEFAULT_PROTO_PORTS: Partial<Record<Protocol, number>> = {
  ssh: 22,
  sftp: 22,
  ftp: 21,
  telnet: 23,
  rsh: 514,
  rdp: 3389,
  vnc: 5900,
  xdmcp: 177,
};

function makeTabFromSession(s: SessionConfig): TerminalTab {
  const hostLabel =
    s.protocol === "local"
      ? "Local Shell"
      : s.protocol === "serial"
        ? s.serialDevice ?? "Serial"
        : s.protocol === "xdmcp" && s.xdmcpMode === "broadcast"
          ? `Broadcast:${s.port ?? 177}`
          : `${s.host ?? ""}:${s.port ?? DEFAULT_PROTO_PORTS[s.protocol] ?? ""}`;
  return {
    id: `tab-${s.id}-${Date.now()}`,
    sessionId: s.id,
    title: `${s.name} (${s.protocol.toUpperCase()})`,
    protocol: s.protocol,
    profile: s.profile,
    hostLabel,
    status: "connecting",
    cwd: s.remotePath || (s.protocol === "ftp" ? "/" : "."),
    logFile: `${s.name.replace(/[^a-zA-Z0-9_-]/g, "_")}.log`,
    sessionConfig: s,
  };
}

function mapSummaryToConfig(dto: SessionSummaryDto): SessionConfig {
  const knownProtocols: Protocol[] = [
    "ssh",
    "sftp",
    "ftp",
    "telnet",
    "rsh",
    "serial",
    "rdp",
    "vnc",
    "xdmcp",
  ];
  const proto: Protocol =
    dto.protocol === "local_shell"
      ? "local"
      : knownProtocols.includes(dto.protocol as Protocol)
        ? (dto.protocol as Protocol)
        : "ssh";
  const auth: AuthType =
    dto.auth_type === "password" || dto.auth_type === "private_key" || dto.auth_type === "agent"
      ? dto.auth_type
      : "none";
  let opts: Record<string, unknown> = {};
  try {
    opts = JSON.parse(dto.options_json || "{}") as Record<string, unknown>;
  } catch {
    opts = {};
  }
  const str = (k: string) => (typeof opts[k] === "string" ? (opts[k] as string) : undefined);
  const num = (k: string) => (typeof opts[k] === "number" ? (opts[k] as number) : undefined);
  const bool = (k: string) => (typeof opts[k] === "boolean" ? (opts[k] as boolean) : undefined);
  const xdmcpModeRaw = str("xdmcpMode");
  const xdmcpMode =
    xdmcpModeRaw === "indirect" || xdmcpModeRaw === "broadcast" ? xdmcpModeRaw : "query";

  return {
    id: dto.id,
    folderId: dto.folder_id,
    name: dto.name,
    protocol: proto,
    host: dto.host ?? undefined,
    port: dto.port ?? undefined,
    username: dto.username ?? undefined,
    jumpHostId: dto.jump_host_id,
    authType: auth,
    keyPath: str("keyPath") ?? str("key_path"),
    hasSecret: dto.has_secret,
    legacyCompat: dto.legacy_compat,
    serialDevice: str("serialDevice"),
    baudRate: num("baudRate"),
    remotePath: str("remotePath"),
    rshLocalUser: str("rshLocalUser"),
    rshCommand: str("rshCommand"),
    rdpDomain: str("rdpDomain"),
    rdpResolution: str("rdpResolution"),
    rdpFullscreen: bool("rdpFullscreen"),
    vncViewOnly: bool("vncViewOnly"),
    clipboardSync: bool("clipboardSync") ?? false,
    xdmcpMode: proto === "xdmcp" ? xdmcpMode : undefined,
    xdmcpDisplay: str("xdmcpDisplay"),
    xdmcpResolution: str("xdmcpResolution"),
    profile: proto === "local" ? "local" : dto.legacy_compat ? "cisco" : "linux",
    syntaxHighlight: true,
    loggingEnabled: true,
  };
}

export function App() {
  const native = isTauriRuntime();

  const [folders, setFolders] = useState<Folder[]>([]);
  const [sessions, setSessions] = useState<SessionConfig[]>([]);
  const [tabs, setTabs] = useState<TerminalTab[]>([]);
  const [activeTabId, setActiveTabId] = useState<string>("");

  const [sidebarMode, setSidebarMode] = useState<SidebarMode>("sessions");
  const [splitMode, setSplitMode] = useState<SplitMode>("1");
  const [multiExec, setMultiExec] = useState(false);
  const [multiExecLiveSync, setMultiExecLiveSync] = useState(true);
  const [multiExecTargetIds, setMultiExecTargetIds] = useState<Set<string>>(() => new Set());
  const [multiExecStatus, setMultiExecStatus] = useState<Record<string, MultiExecTabStatus>>({});
  const [syntaxHighlight, setSyntaxHighlight] = useState(true);
  const [loggingEnabled, setLoggingEnabled] = useState(true);
  const [followFolder, setFollowFolder] = useState(true);
  const [vaultUnlocked, setVaultUnlocked] = useState(false);
  const [vaultModalDismissed, setVaultModalDismissed] = useState(!native);
  const [vaultInitialized, setVaultInitialized] = useState(false);

  const [tunnels, setTunnels] = useState<TunnelRule[]>([]);
  const [snippets, setSnippets] = useState<CommandSnippet[]>([]);
  const [macros, setMacros] = useState<MacroDefinition[]>([]);
  const [editingMacro, setEditingMacro] = useState<{ draft: MacroDefinition | null } | null>(null);
  const [macroVarPrompt, setMacroVarPrompt] = useState<{
    macro: MacroDefinition;
    targetTabIds: string[];
    defaults: Record<string, string>;
  } | null>(null);
  const [lastMacroVars, setLastMacroVars] = useState<Record<string, string>>({});
  const [activeMacroRun, setActiveMacroRun] = useState<{
    runId: string;
    macroId: string;
    progressByTab: Record<string, MacroProgressEvent>;
  } | null>(null);
  const [recordingTabId, setRecordingTabId] = useState<string | null>(null);
  const [captureRecordDelays, setCaptureRecordDelays] = useState(false);
  const [recordedSteps, setRecordedSteps] = useState<MacroStep[]>([]);
  const recordBufferRef = useRef<string>("");
  const lastRecordTsRef = useRef<number>(0);
  const recordingStateRef = useRef<{ tabId: string | null; captureDelays: boolean; stepCount: number }>({
    tabId: null,
    captureDelays: false,
    stepCount: 0,
  });
  recordingStateRef.current = {
    tabId: recordingTabId,
    captureDelays: captureRecordDelays,
    stepCount: recordedSteps.length,
  };
  const [daemons, setDaemons] = useState<LocalDaemon[]>(BUILTIN_DAEMONS);

  const [showNewSession, setShowNewSession] = useState(false);
  const [editingSession, setEditingSession] = useState<SessionConfig | null>(null);
  const [showSettings, setShowSettings] = useState(false);
  const [settingsInitialSection, setSettingsInitialSection] = useState("terminal");
  const [appSettings, setAppSettings] = useState<AppSettingsDto>({
    strict_tofu: false,
    vault_autolock_minutes: 15,
    font_size: 13,
    scrollback_lines: 10000,
    copy_on_select: true,
  });
  const [showToolsSuite, setShowToolsSuite] = useState(false);
  const [hostKeyQueue, setHostKeyQueue] = useState<Exclude<HostKeyModalState, null>[]>([]);
  const [editingFile, setEditingFile] = useState<{
    entry: SftpEntry;
    path: string;
    protocol: "sftp" | "ftp";
    tabId: string;
  } | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [clipboardHistory, setClipboardHistory] = useState<ClipboardHistoryItem[]>([]);

  const [injectedByTab, setInjectedByTab] = useState<Record<string, { seq: number; command: string }>>({});
  const pendingBackendOpenRef = useRef<Map<string, SessionConfig>>(new Map());

  const hostKeyModal: HostKeyModalState = hostKeyQueue[0] ?? null;

  const popHostKeyModal = () => {
    setHostKeyQueue((prev) => prev.slice(1));
  };

  const showToast = useCallback((msg: string) => {
    setToast(msg);
    window.setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 3400);
  }, []);

  const recordClipboardHistory = (source: string, text: string) => {
    const trimmed = text;
    if (!trimmed) return;
    setClipboardHistory((prev) => {
      const deduped = prev.filter((item) => item.text !== trimmed);
      return [
        {
          id: `clip-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          text: trimmed,
          source,
          timestamp: Date.now(),
        },
        ...deduped,
      ].slice(0, 12);
    });
  };

  const refreshWorkspaceFromStore = async () => {
    if (!native) return;
    await Promise.all([
      rusttermIpc
        .listFolders()
        .then((rows) => setFolders(rows.map((f) => ({ id: f.id, name: f.name }))))
        .catch(() => {}),
      rusttermIpc
        .listSessions()
        .then((rows) => setSessions(rows.map(mapSummaryToConfig)))
        .catch(() => {}),
      rusttermIpc
        .listTunnels()
        .then((rows) =>
          setTunnels((prev) => {
            const activeMap = new Map(prev.map((t) => [t.id, t.active]));
            return rows.map((t) => ({
              id: t.id,
              name: t.name,
              mode: (t.mode === "R" || t.mode === "D" ? t.mode : "L") as "L" | "R" | "D",
              localBind: t.local_bind,
              remoteTarget: t.remote_target,
              sessionId: t.session_id,
              active: activeMap.get(t.id) ?? false,
            }));
          })
        )
        .catch(() => {}),
      rusttermIpc
        .listSnippets()
        .then((rows) => setSnippets(rows))
        .catch(() => {}),
      rusttermIpc
        .listMacros()
        .then((rows) => setMacros(rows))
        .catch(() => {}),
    ]);
  };

  // Hydrate all real persisted state from SQLite + subscribe to Tauri events
  useEffect(() => {
    if (!native) return;
    let cancelled = false;
    const cleanups: Array<() => void> = [];

    rusttermIpc
      .vaultStatus()
      .then((st) => {
        if (cancelled) return;
        setVaultInitialized(st.initialized);
        setVaultUnlocked(st.unlocked);
        if (st.unlocked) setVaultModalDismissed(true);
      })
      .catch(() => {});

    rusttermIpc
      .listFolders()
      .then((rows) => {
        if (cancelled) return;
        setFolders(rows.map((f) => ({ id: f.id, name: f.name })));
      })
      .catch(() => {});

    rusttermIpc
      .listSessions()
      .then((rows) => {
        if (cancelled) return;
        setSessions(rows.map(mapSummaryToConfig));
      })
      .catch(() => {});

    rusttermIpc
      .listTunnels()
      .then((rows) => {
        if (cancelled) return;
        setTunnels(
          rows.map((t) => ({
            id: t.id,
            name: t.name,
            mode: (t.mode === "R" || t.mode === "D" ? t.mode : "L") as "L" | "R" | "D",
            localBind: t.local_bind,
            remoteTarget: t.remote_target,
            sessionId: t.session_id,
            active: false,
          }))
        );
      })
      .catch(() => {});

    rusttermIpc
      .listSnippets()
      .then((rows) => {
        if (cancelled) return;
        setSnippets(rows);
      })
      .catch(() => {});

    rusttermIpc
      .listMacros()
      .then((rows) => {
        if (cancelled) return;
        setMacros(rows);
      })
      .catch(() => {});

    rusttermIpc
      .getAppSettings()
      .then((s) => {
        if (cancelled) return;
        setAppSettings(s);
      })
      .catch(() => {});

    // Open one real local shell PTY tab on startup
    const bootSession: SessionConfig = {
      id: "local-boot",
      folderId: null,
      name: "Local Shell",
      protocol: "local",
      authType: "none",
      profile: "local",
      syntaxHighlight: true,
      loggingEnabled: false,
    };
    const bootTab = makeTabFromSession(bootSession);
    pendingBackendOpenRef.current.set(bootTab.id, bootSession);
    setTabs([bootTab]);
    setActiveTabId(bootTab.id);

    rusttermIpc
      .onVaultLocked(() => {
        if (cancelled) return;
        setVaultUnlocked(false);
        setVaultModalDismissed(false);
        setClipboardHistory([]);
        setEditingSession((prev) => (prev ? { ...prev, password: undefined } : null));
        setSessions((prev) =>
          prev.map((s) => (s.password ? { ...s, password: undefined } : s))
        );
        setTabs((prev) =>
          prev.map((t) =>
            t.sessionConfig?.password
              ? { ...t, sessionConfig: { ...t.sessionConfig, password: undefined } }
              : t
          )
        );
        showToast("Vault auto-locked · active sessions continue in background");
      })
      .then((u) => (cancelled ? u() : cleanups.push(u)))
      .catch(() => {});

    rusttermIpc
      .onHostKeyPrompt((ev) => {
        if (cancelled) return;
        setHostKeyQueue((prev) => [
          ...prev,
          {
            kind: "tofu",
            challengeId: ev.challenge_id,
            tabId: ev.tab_id,
            hostPort: ev.host_port,
            keyType: ev.key_type,
            fingerprint: ev.fingerprint,
          },
        ]);
      })
      .then((u) => (cancelled ? u() : cleanups.push(u)))
      .catch(() => {});

    rusttermIpc
      .onHostKeyMismatch((ev) => {
        if (cancelled) return;
        setHostKeyQueue((prev) => [
          ...prev,
          {
            kind: "mitm",
            tabId: ev.tab_id,
            hostPort: ev.host_port,
            expected: ev.expected,
            actual: ev.actual,
          },
        ]);
      })
      .then((u) => (cancelled ? u() : cleanups.push(u)))
      .catch(() => {});

    rusttermIpc
      .onDaemonLog((ev) => {
        if (cancelled) return;
        const kind = ev.daemon.toLowerCase();
        setDaemons((prev) =>
          prev.map((d) =>
            d.kind === kind
              ? { ...d, logs: [...d.logs.slice(-49), `[${ev.severity}] ${ev.message}`] }
              : d
          )
        );
      })
      .then((u) => (cancelled ? u() : cleanups.push(u)))
      .catch(() => {});

    rusttermIpc
      .onRemoteClipboard((ev) => {
        if (cancelled) return;
        navigator.clipboard?.writeText(ev.text).catch(() => {});
        recordClipboardHistory(ev.source_label, ev.text);
        if (ev.forwarded_tabs.length > 0) {
          showToast(
            `Clipboard synced from ${ev.source_label} → local + ${ev.forwarded_tabs.length} open remote${ev.forwarded_tabs.length > 1 ? "s" : ""}`
          );
        } else {
          showToast(`Clipboard received from ${ev.source_label}`);
        }
      })
      .then((u) => (cancelled ? u() : cleanups.push(u)))
      .catch(() => {});

    rusttermIpc
      .onMacroProgress((ev) => {
        if (cancelled) return;
        setActiveMacroRun((prev) => {
          if (!prev || prev.runId !== ev.run_id) return prev;
          return {
            ...prev,
            progressByTab: {
              ...prev.progressByTab,
              [ev.tab_id]: ev,
            },
          };
        });
        setMultiExecStatus((prev) => ({
          ...prev,
          [ev.tab_id]:
            ev.status === "running"
              ? { state: "running", detail: `${ev.step_index + 1}/${ev.total_steps}` }
              : ev.status === "done"
                ? { state: "ok", detail: ev.detail }
                : ev.status === "cancelled"
                  ? { state: "cancelled", detail: ev.detail }
                  : { state: "error", detail: ev.detail },
        }));
      })
      .then((u) => (cancelled ? u() : cleanups.push(u)))
      .catch(() => {});

    return () => {
      cancelled = true;
      for (const fn of cleanups) fn();
    };
  }, [native]);

  const activeTab = useMemo(
    () => tabs.find((t) => t.id === activeTabId) ?? tabs[0] ?? null,
    [tabs, activeTabId]
  );

  const markTabStatus = useCallback((tabId: string, status: TerminalTab["status"]) => {
    setTabs((prev) => prev.map((t) => (t.id === tabId ? { ...t, status } : t)));
  }, []);

  const executeMacroRun = async (
    macro: MacroDefinition,
    targetTabIds: string[],
    vars: Record<string, string>,
    perTabBuiltins = false
  ) => {
    if (!native) {
      showToast("Native Tauri runtime required to run macros");
      return;
    }
    if (targetTabIds.length === 0) {
      showToast("Select or open a connected terminal tab first");
      return;
    }
    const runId = `mrun-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    setActiveMacroRun({ runId, macroId: macro.id, progressByTab: {} });
    try {
      let perTabVars: Record<string, Record<string, string>> | undefined;
      if (perTabBuiltins && targetTabIds.length > 1) {
        perTabVars = {};
        for (const tid of targetTabIds) {
          const targetTab = tabs.find((t) => t.id === tid);
          const tabBuiltins: Record<string, string> = {};
          if (!vars.HOST && targetTab?.sessionConfig?.host) {
            tabBuiltins.HOST = targetTab.sessionConfig.host;
          }
          if (!vars.HOSTNAME && targetTab?.sessionConfig?.name) {
            tabBuiltins.HOSTNAME = targetTab.sessionConfig.name;
          }
          if (!vars.USER && targetTab?.sessionConfig?.username) {
            tabBuiltins.USER = targetTab.sessionConfig.username;
          }
          if (Object.keys(tabBuiltins).length > 0) {
            perTabVars[tid] = tabBuiltins;
          }
        }
      }
      const results = await rusttermIpc.runMacroOnTabs({
        runId,
        macroId: macro.id,
        tabIds: targetTabIds,
        vars,
        perTabVars,
      });
      setMultiExecStatus((prev) => {
        const next = { ...prev };
        for (const r of results) {
          next[r.tab_id] =
            r.status === "done"
              ? { state: "ok", detail: `Completed (${r.steps_completed} steps)` }
              : r.status === "cancelled"
                ? { state: "cancelled", detail: r.error ?? "Cancelled" }
                : { state: "error", detail: r.error ?? "Macro failed" };
        }
        return next;
      });
      const okCount = results.filter((r) => r.status === "done").length;
      const cancelledCount = results.filter((r) => r.status === "cancelled").length;
      const failed = results.filter((r) => r.status === "error");
      if (cancelledCount > 0 && failed.length === 0) {
        showToast(`Macro "${macro.name}" cancelled (${okCount}/${results.length} completed)`);
      } else if (failed.length > 0) {
        showToast(
          `Macro "${macro.name}": ${okCount}/${results.length} OK, ${failed.length} failed (${failed[0].error ?? "error"})`
        );
      } else {
        showToast(`Macro "${macro.name}" completed on ${okCount}/${results.length} tab${results.length === 1 ? "" : "s"}`);
      }
    } catch (err) {
      showToast(`Macro error: ${String(err)}`);
    } finally {
      setActiveMacroRun((prev) => (prev?.runId === runId ? null : prev));
    }
  };

  const triggerMacroRun = (macro: MacroDefinition, targetTabIds: string[]) => {
    const eligible = targetTabIds.filter((id) => {
      const t = tabs.find((x) => x.id === id);
      return t && isTerminalProtocol(t.protocol) && t.status === "connected";
    });
    if (eligible.length === 0) {
      showToast("Select or open a connected terminal tab first");
      return;
    }
    const varNames = extractMacroVariables(macro);
    if (varNames.length > 0) {
      const BUILTIN_VARS = new Set(["HOST", "HOSTNAME", "USER"]);
      const customVars = varNames.filter((v) => !BUILTIN_VARS.has(v));
      if (eligible.length > 1 && customVars.length === 0) {
        // Multi-tab macro referencing only built-in host variables: resolve per tab automatically
        void executeMacroRun(macro, eligible, {}, true);
        return;
      }
      const primary = tabs.find((t) => t.id === eligible[0]) ?? activeTab;
      const defaults: Record<string, string> = { ...lastMacroVars };
      if (eligible.length > 1) {
        // Leave built-in host variables blank by default in MultiExec so empty values resolve per tab
        delete defaults.HOST;
        delete defaults.HOSTNAME;
        delete defaults.USER;
      } else {
        if (!defaults.HOST && primary?.sessionConfig?.host) {
          defaults.HOST = primary.sessionConfig.host;
        }
        if (!defaults.HOSTNAME && primary?.sessionConfig?.name) {
          defaults.HOSTNAME = primary.sessionConfig.name;
        }
        if (!defaults.USER && primary?.sessionConfig?.username) {
          defaults.USER = primary.sessionConfig.username;
        }
      }
      setMacroVarPrompt({ macro, targetTabIds: eligible, defaults });
      return;
    }
    executeMacroRun(macro, eligible, {});
  };

  const cancelActiveMacroRun = async () => {
    if (!activeMacroRun || !native) return;
    await rusttermIpc.cancelMacroRun(activeMacroRun.runId).catch(() => {});
  };

  const handleRecordTerminalInput = useCallback((tabId: string, data: string) => {
    const rec = recordingStateRef.current;
    if (!rec.tabId || rec.tabId !== tabId || !data) return;

    const now = Date.now();
    const newSteps: MacroStep[] = [];
    const maybeAddDelay = () => {
      if (
        rec.captureDelays &&
        lastRecordTsRef.current > 0 &&
        recordBufferRef.current.length === 0 &&
        (rec.stepCount > 0 || newSteps.length > 0)
      ) {
        const gap = now - lastRecordTsRef.current;
        if (gap > 500) {
          newSteps.push({ type: "delay", ms: Math.min(30000, Math.round(gap)) });
        }
      }
    };

    // Ignore multi-byte ANSI CSI/SS3 sequences (e.g. arrow keys); keep standalone ESC
    if (data.startsWith("\x1b") && data.length > 1) {
      return;
    }

    for (let i = 0; i < data.length; i += 1) {
      const ch = data[i];
      if (ch === "\r" || ch === "\n") {
        maybeAddDelay();
        newSteps.push({ type: "send", payload: `${recordBufferRef.current}<ENTER>` });
        recordBufferRef.current = "";
        lastRecordTsRef.current = now;
      } else if (ch === "\x03") {
        maybeAddDelay();
        newSteps.push({ type: "send", payload: `${recordBufferRef.current}<CTRL+C>` });
        recordBufferRef.current = "";
        lastRecordTsRef.current = now;
      } else if (ch === "\x04") {
        maybeAddDelay();
        newSteps.push({ type: "send", payload: `${recordBufferRef.current}<CTRL+D>` });
        recordBufferRef.current = "";
        lastRecordTsRef.current = now;
      } else if (ch === "\x1b") {
        maybeAddDelay();
        newSteps.push({ type: "send", payload: `${recordBufferRef.current}<ESC>` });
        recordBufferRef.current = "";
        lastRecordTsRef.current = now;
      } else if (ch === "\t") {
        maybeAddDelay();
        recordBufferRef.current += "<TAB>";
        lastRecordTsRef.current = now;
      } else if (ch === "\x7f" || ch === "\b") {
        if (recordBufferRef.current.endsWith("<TAB>")) {
          recordBufferRef.current = recordBufferRef.current.slice(0, -5);
        } else if (recordBufferRef.current.length > 0) {
          recordBufferRef.current = recordBufferRef.current.slice(0, -1);
        }
      } else if (ch >= " ") {
        maybeAddDelay();
        recordBufferRef.current += ch;
        lastRecordTsRef.current = now;
      }
    }

    if (newSteps.length > 0) {
      setRecordedSteps((prev) => [...prev, ...newSteps]);
    }
  }, []);

  const terminalTabs = useMemo(
    () => tabs.filter((t) => isTerminalProtocol(t.protocol)),
    [tabs]
  );

  const activeMultiExecTargets = useMemo(
    () =>
      terminalTabs
        .filter((t) => t.status === "connected" && multiExecTargetIds.has(t.id))
        .map((t) => t.id),
    [terminalTabs, multiExecTargetIds]
  );

  const recordBroadcastStatus = (
    results: Array<[string, string | null]>,
    notifySummary: boolean
  ) => {
    setMultiExecStatus((prev) => {
      const next = { ...prev };
      for (const [tid, err] of results) {
        next[tid] = err
          ? { state: "error", detail: err }
          : { state: "ok", detail: "Delivered" };
      }
      return next;
    });
    const failed = results.filter(([, err]) => err !== null);
    const okCount = results.length - failed.length;
    if (failed.length > 0) {
      const firstTab = tabs.find((t) => t.id === failed[0][0])?.title ?? failed[0][0];
      showToast(`Broadcast: ${okCount}/${results.length} OK · ${firstTab}: ${failed[0][1]}`);
    } else if (notifySummary) {
      showToast(`Sent to ${okCount}/${results.length} terminal tab${results.length === 1 ? "" : "s"}`);
    }
  };

  // Global macro hotkey listener (skips regular inputs; allows Cmd/Ctrl+Shift combos inside xterm)
  const triggerMacroRunRef = useRef(triggerMacroRun);
  triggerMacroRunRef.current = triggerMacroRun;
  const hotkeyCtxRef = useRef({
    macros,
    activeTab,
    multiExec,
    activeMultiExecTargets,
    modalOpen: false,
    activeMacroRun,
  });
  hotkeyCtxRef.current = {
    macros,
    activeTab,
    multiExec,
    activeMultiExecTargets,
    modalOpen:
      editingMacro !== null ||
      macroVarPrompt !== null ||
      showSettings ||
      showNewSession ||
      showToolsSuite ||
      hostKeyModal !== null ||
      editingFile !== null ||
      (!vaultUnlocked && !vaultModalDismissed),
    activeMacroRun,
  };

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const ctx = hotkeyCtxRef.current;
      if (ctx.modalOpen || ctx.activeMacroRun || ctx.macros.length === 0) return;

      // Never intercept shortcuts while interacting with an embedded remote desktop viewer
      const activeProto = ctx.activeTab?.protocol;
      if (activeProto === "rdp" || activeProto === "vnc" || activeProto === "xdmcp") return;

      const combo = normalizeKeyboardCombo(e);
      if (!combo) return;

      const target = e.target as HTMLElement | null;
      if (
        target?.tagName === "CANVAS" ||
        target?.closest?.(".remote-live-shell, .remote-login-stage")
      ) {
        return;
      }
      const isXtermHelper = !!target?.classList?.contains("xterm-helper-textarea");
      const isEditable =
        !!target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable);
      if (isEditable && !(isXtermHelper && e.shiftKey && (e.metaKey || e.ctrlKey))) {
        return;
      }

      const matched = ctx.macros.find(
        (m) => m.hotkey && m.hotkey.toLowerCase() === combo.toLowerCase()
      );
      if (!matched) return;
      e.preventDefault();
      e.stopPropagation();
      const targets = ctx.multiExec
        ? ctx.activeMultiExecTargets
        : ctx.activeTab
          ? [ctx.activeTab.id]
          : [];
      triggerMacroRunRef.current(matched, targets);
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, []);

  const scrubTabPassword = useCallback((tabId: string) => {
    setTabs((prev) =>
      prev.map((t) =>
        t.id === tabId && t.sessionConfig?.password
          ? { ...t, sessionConfig: { ...t.sessionConfig, password: undefined } }
          : t
      )
    );
  }, []);

  const spawnBackendForTab = (tabId: string, sess: SessionConfig, cols: number, rows: number) => {
    if (!native) return;
    if (sess.protocol === "local") {
      rusttermIpc
        .openLocalTab({ tabId, cols, rows, syntaxHighlight, loggingEnabled })
        .then(() => markTabStatus(tabId, "connected"))
        .catch((e) => {
          markTabStatus(tabId, "disconnected");
          showToast(`Local PTY error: ${String(e)}`);
        });
    } else if (sess.protocol === "serial" && sess.serialDevice) {
      rusttermIpc
        .openSerialTab({
          tabId,
          config: {
            device: sess.serialDevice,
            baud_rate: sess.baudRate ?? 9600,
            data_bits: 8,
            parity: "none",
            stop_bits: 1,
            flow_control: "none",
          },
          syntaxHighlight,
        })
        .then(() => markTabStatus(tabId, "connected"))
        .catch((e) => {
          markTabStatus(tabId, "disconnected");
          showToast(`Serial error: ${String(e)}`);
        });
    } else if (sess.protocol === "telnet" && sess.host) {
      rusttermIpc
        .openTelnetTab({
          tabId,
          host: sess.host,
          port: sess.port ?? 23,
          syntaxHighlight,
          loggingEnabled,
        })
        .then(() => markTabStatus(tabId, "connected"))
        .catch((e) => {
          markTabStatus(tabId, "disconnected");
          showToast(`Telnet error: ${String(e)}`);
        });
    } else if (sess.protocol === "rsh" && sess.host) {
      rusttermIpc
        .openRshTab({
          tab_id: tabId,
          host: sess.host,
          port: sess.port ?? 514,
          local_user: sess.rshLocalUser,
          remote_user: sess.username ?? "root",
          command: sess.rshCommand,
          syntax_highlight: syntaxHighlight,
          logging_enabled: loggingEnabled,
        })
        .then(() => markTabStatus(tabId, "connected"))
        .catch((e) => {
          markTabStatus(tabId, "disconnected");
          showToast(`RSH error: ${String(e)}`);
        });
    } else if (sess.protocol === "ssh" && sess.host) {
      const transientPw = sess.password;
      // Immediately scrub plaintext password from tab state once connect IPC is invoked
      if (transientPw) {
        scrubTabPassword(tabId);
      }
      rusttermIpc
        .openSshTab({
          tab_id: tabId,
          host: sess.host,
          port: sess.port ?? 22,
          username: sess.username ?? "root",
          password: transientPw,
          private_key_path: sess.authType === "private_key" ? sess.keyPath : undefined,
          use_agent: sess.authType === "agent",
          saved_session_id: sess.id,
          cols,
          rows,
          legacy_compat: sess.legacyCompat ?? sess.profile === "cisco",
          syntax_highlight: syntaxHighlight,
          logging_enabled: loggingEnabled,
        })
        .then(() => {
          markTabStatus(tabId, "connected");
          showToast(`Connected to ${sess.name}`);
        })
        .catch((e) => {
          markTabStatus(tabId, "disconnected");
          showToast(`SSH error: ${String(e)}`);
        });
    }
  };

  const spawnBackendRef = useRef(spawnBackendForTab);
  spawnBackendRef.current = spawnBackendForTab;
  const followFolderRef = useRef(followFolder);
  followFolderRef.current = followFolder;
  const recordBroadcastRef = useRef(recordBroadcastStatus);
  recordBroadcastRef.current = recordBroadcastStatus;

  const handleTerminalReady = useCallback((tabId: string, cols: number, rows: number) => {
    const pending = pendingBackendOpenRef.current.get(tabId);
    if (pending) {
      pendingBackendOpenRef.current.delete(tabId);
      spawnBackendRef.current(tabId, pending, cols, rows);
    }
  }, []);

  const handleTerminalCwdChange = useCallback((tabId: string, newCwd: string) => {
    if (!followFolderRef.current) return;
    setTabs((prev) => prev.map((t) => (t.id === tabId ? { ...t, cwd: newCwd } : t)));
  }, []);

  const handleTerminalClosed = useCallback(
    (tabId: string) => markTabStatus(tabId, "disconnected"),
    [markTabStatus]
  );

  const handleTerminalBroadcastResult = useCallback(
    (res: Array<[string, string | null]>) => recordBroadcastRef.current(res, false),
    []
  );

  const openSession = (sess: SessionConfig) => {
    const existing = tabs.find((t) => t.sessionId === sess.id && t.status !== "disconnected");
    if (existing) {
      setActiveTabId(existing.id);
      return;
    }
    const newTab = makeTabFromSession(sess);
    if (native) {
      pendingBackendOpenRef.current.set(newTab.id, sess);
    }
    setTabs((prev) => [...prev, newTab]);
    setActiveTabId(newTab.id);
  };

  const closeTab = (id: string) => {
    if (native) {
      rusttermIpc.tabClose(id).catch(() => {});
    }
    setMultiExecTargetIds((prev) => {
      if (!prev.has(id)) return prev;
      const next = new Set(prev);
      next.delete(id);
      return next;
    });
    setMultiExecStatus((prev) => {
      if (!(id in prev)) return prev;
      const next = { ...prev };
      delete next[id];
      return next;
    });
    if (recordingTabId === id) {
      setRecordingTabId(null);
      setRecordedSteps([]);
      recordBufferRef.current = "";
    }
    setTabs((prev) => {
      const next = prev.filter((t) => t.id !== id);
      if (activeTabId === id) {
        setActiveTabId(next[0]?.id ?? "");
      }
      return next;
    });
  };

  const injectCommand = (targetTabIds: string[], command: string) => {
    const seq = Date.now() + Math.random();
    setInjectedByTab((prev) => {
      const next = { ...prev };
      for (const id of targetTabIds) {
        next[id] = { seq, command };
      }
      return next;
    });
  };

  const visiblePaneIds: Set<string> = useMemo(() => {
    if (tabs.length === 0) return new Set();
    if (splitMode === "1") return new Set([activeTab?.id ?? tabs[0].id]);
    const maxCount = splitMode === "4" ? 4 : 2;
    const ordered = activeTab
      ? [activeTab, ...tabs.filter((t) => t.id !== activeTab.id)]
      : tabs;
    return new Set(ordered.slice(0, maxCount).map((t) => t.id));
  }, [tabs, activeTab, splitMode]);

  return (
    <div className="app-shell">
      <header className="window-titlebar">
        <div className="titlebar-left">
          {!native && (
            <div className="traffic-lights">
              <span className="traffic-dot" style={{ background: "#ff5f56" }} />
              <span className="traffic-dot" style={{ background: "#ffbd2e" }} />
              <span className="traffic-dot" style={{ background: "#27c93f" }} />
            </div>
          )}
          <div className="app-title">
            <span className="brand-dot" />
            <span>RTermus</span>
            <span className="version-tag">v0.1</span>
          </div>
        </div>

        <nav className="menu-strip">
          <button className="menu-item" onClick={() => setSidebarMode("sessions")}>Sessions</button>
          <button className="menu-item" onClick={() => setSidebarMode("sftp")}>SFTP</button>
          <button className="menu-item" onClick={() => setSplitMode(splitMode === "1" ? "2v" : "1")}>Split</button>
          <button className="menu-item" onClick={() => setSidebarMode("tunnels")}>Tunnels</button>
          <button className="menu-item" onClick={() => setSidebarMode("servers")}>Servers</button>
          <button className="menu-item" onClick={() => setSidebarMode("macros")}>Macros</button>
          <button className="menu-item" onClick={() => setShowToolsSuite(true)}>Tools</button>
          <button
            className="menu-item"
            onClick={() => {
              setSettingsInitialSection("terminal");
              setShowSettings(true);
            }}
          >
            Settings
          </button>
        </nav>
      </header>

      <ActionRibbon
        sidebarMode={sidebarMode}
        splitMode={splitMode}
        multiExec={multiExec}
        syntaxHighlight={syntaxHighlight}
        loggingEnabled={loggingEnabled}
        vaultUnlocked={vaultUnlocked}
        onNewSession={() => {
          setEditingSession(null);
          setShowNewSession(true);
        }}
        onQuickLocal={() => {
          openSession({
            id: `local-${Date.now()}`,
            folderId: null,
            name: "Local Shell",
            protocol: "local",
            authType: "none",
            profile: "local",
            syntaxHighlight,
            loggingEnabled,
          });
        }}
        onSelectSidebar={setSidebarMode}
        onToggleMultiExec={() => {
          if (!multiExec) {
            const connectedTerminals = terminalTabs
              .filter((t) => t.status === "connected")
              .map((t) => t.id);
            setMultiExecTargetIds(new Set(connectedTerminals));
            setMultiExecStatus({});
            setMultiExecLiveSync(true);
            setMultiExec(true);
            if (connectedTerminals.length === 0) {
              showToast("No connected terminal tabs available for Multi-Execution");
            } else {
              showToast(
                `Multi-Execution ON: ${connectedTerminals.length} terminal tab${connectedTerminals.length === 1 ? "" : "s"} selected`
              );
            }
          } else {
            setMultiExec(false);
            showToast("Multi-Execution OFF");
          }
        }}
        onChangeSplit={setSplitMode}
        onToggleHighlight={() => setSyntaxHighlight((v) => !v)}
        onToggleLogging={() => setLoggingEnabled((v) => !v)}
        onToggleVault={() => {
          if (vaultUnlocked) {
            if (native) rusttermIpc.vaultLock().catch(() => {});
            setVaultUnlocked(false);
            setVaultModalDismissed(false);
          } else {
            setVaultModalDismissed(false);
          }
        }}
        onOpenToolsSuite={() => setShowToolsSuite(true)}
        onOpenSettings={() => {
          setSettingsInitialSection("terminal");
          setShowSettings(true);
        }}
      />

      {multiExec && (
        <MultiExecBar
          terminalTabs={terminalTabs}
          folders={folders}
          sessions={sessions}
          selectedTabIds={multiExecTargetIds}
          liveSync={multiExecLiveSync}
          macros={macros}
          activeMacroRunId={activeMacroRun?.runId ?? null}
          tabStatus={multiExecStatus}
          onToggleTab={(tabId) => {
            setMultiExecTargetIds((prev) => {
              const next = new Set(prev);
              if (next.has(tabId)) next.delete(tabId);
              else next.add(tabId);
              return next;
            });
          }}
          onSelectAll={() => {
            setMultiExecTargetIds(
              new Set(terminalTabs.filter((t) => t.status === "connected").map((t) => t.id))
            );
          }}
          onSelectNone={() => setMultiExecTargetIds(new Set())}
          onSelectByFolder={(folderId) => {
            const sessById = new Map(sessions.map((s) => [s.id, s]));
            const matched = terminalTabs
              .filter((t) => {
                if (t.status !== "connected") return false;
                const fid = t.sessionConfig?.folderId ?? sessById.get(t.sessionId)?.folderId ?? null;
                return fid === folderId;
              })
              .map((t) => t.id);
            setMultiExecTargetIds(new Set(matched));
            const folderName = folders.find((f) => f.id === folderId)?.name ?? "folder";
            showToast(`Selected ${matched.length} tab${matched.length === 1 ? "" : "s"} from "${folderName}"`);
          }}
          onToggleLiveSync={() => setMultiExecLiveSync((v) => !v)}
          onSendCommand={async (cmd) => {
            if (activeMultiExecTargets.length === 0) {
              showToast("Select at least one connected terminal tab first");
              return;
            }
            const expanded = expandSnippetTokens(cmd);
            const endsCtrl =
              expanded.endsWith("\r") ||
              expanded.endsWith("\x03") ||
              expanded.endsWith("\x04") ||
              expanded.endsWith("\x1b");
            const payload = endsCtrl ? expanded : `${expanded}\r`;
            if (!native) {
              injectCommand(activeMultiExecTargets, cmd);
              return;
            }
            try {
              const res = await rusttermIpc.tabBroadcast(activeMultiExecTargets, payload);
              recordBroadcastStatus(res, true);
            } catch (e) {
              showToast(`Broadcast error: ${String(e)}`);
            }
          }}
          onSendCtrlC={async () => {
            if (activeMultiExecTargets.length === 0) return;
            if (!native) return;
            try {
              const res = await rusttermIpc.tabBroadcast(activeMultiExecTargets, "\x03");
              recordBroadcastStatus(res, true);
            } catch (e) {
              showToast(`Broadcast error: ${String(e)}`);
            }
          }}
          onRunMacro={(mac) => triggerMacroRun(mac, activeMultiExecTargets)}
          onCancelMacro={cancelActiveMacroRun}
          onExit={() => {
            setMultiExec(false);
            showToast("Multi-Execution OFF");
          }}
        />
      )}

      <div className="workspace-body">
        <aside className="activity-rail">
          {(
            [
              ["sessions", "Sess", ListTree],
              ["sftp", "SFTP", FolderOpen],
              ["tunnels", "Tnl", ArrowLeftRight],
              ["macros", "Mac", Play],
              ["servers", "Srv", Server],
              ["tools", "Tools", Wrench],
            ] as const
          ).map(([mode, label, Icon]) => (
            <button
              key={mode}
              className={`rail-btn ${sidebarMode === mode ? "active" : ""}`}
              onClick={() => setSidebarMode(mode)}
              title={label}
            >
              <Icon size={16} />
              <span>{label}</span>
            </button>
          ))}
        </aside>

        <aside className="left-sidebar">
          <LeftSidebar
            mode={sidebarMode}
            folders={folders}
            sessions={sessions}
            activeTab={activeTab}
            vaultUnlocked={vaultUnlocked}
            followFolder={followFolder}
            tunnels={tunnels}
            snippets={snippets}
            macros={macros}
            activeMacroRun={activeMacroRun}
            recordingMacro={
              recordingTabId
                ? {
                    tabId: recordingTabId,
                    tabTitle: tabs.find((t) => t.id === recordingTabId)?.title ?? "Terminal",
                    stepCount: recordedSteps.length + (recordBufferRef.current ? 1 : 0),
                    captureDelays: captureRecordDelays,
                  }
                : null
            }
            daemons={daemons}
            onOpenSession={openSession}
            onEditSession={(sess) => {
              setEditingSession(sess);
              setShowNewSession(true);
            }}
            onCloneSession={async (sess) => {
              if (native) {
                try {
                  const clonedDto = await rusttermIpc.cloneSession(sess.id);
                  const clonedCfg = mapSummaryToConfig(clonedDto);
                  setSessions((prev) => [...prev, clonedCfg]);
                  showToast(`Cloned "${sess.name}" → "${clonedCfg.name}"`);
                  return;
                } catch (e) {
                  showToast(`Clone error: ${String(e)}`);
                  return;
                }
              }
              const copy: SessionConfig = {
                ...sess,
                id: `s-${Date.now()}`,
                name: `${sess.name} (Copy)`,
              };
              setSessions((prev) => [...prev, copy]);
              showToast(`Cloned "${sess.name}"`);
            }}
            onDeleteSession={async (id) => {
              if (native) {
                await rusttermIpc.deleteSession(id).catch((e) => showToast(String(e)));
              }
              setSessions((prev) => prev.filter((s) => s.id !== id));
              showToast("Host deleted");
            }}
            onCreateFolder={async (name) => {
              if (native) {
                try {
                  const created = await rusttermIpc.createFolder(name);
                  setFolders((prev) => [...prev, { id: created.id, name: created.name }]);
                  showToast(`Created group "${created.name}"`);
                } catch (e) {
                  showToast(`Group error: ${String(e)}`);
                }
              }
            }}
            onDeleteFolder={async (id) => {
              const target = folders.find((f) => f.id === id);
              if (native) {
                try {
                  await rusttermIpc.deleteFolder(id);
                } catch (e) {
                  showToast(`Delete group error: ${String(e)}`);
                  return;
                }
              }
              setFolders((prev) => prev.filter((f) => f.id !== id));
              setSessions((prev) =>
                prev.map((s) => (s.folderId === id ? { ...s, folderId: null } : s))
              );
              showToast(`Deleted group "${target?.name ?? ""}" (hosts moved to Ungrouped)`);
            }}
            onMoveSessionToFolder={async (sessionId, folderId) => {
              if (native) {
                try {
                  await rusttermIpc.moveSessionToFolder(sessionId, folderId);
                } catch (e) {
                  showToast(`Move host error: ${String(e)}`);
                  return;
                }
              }
              setSessions((prev) =>
                prev.map((s) => (s.id === sessionId ? { ...s, folderId } : s))
              );
              const groupName = folderId
                ? folders.find((f) => f.id === folderId)?.name ?? "group"
                : "Ungrouped";
              showToast(`Moved host to ${groupName}`);
            }}
            onNewSession={() => {
              setEditingSession(null);
              setShowNewSession(true);
            }}
            onOpenExportImport={() => {
              setSettingsInitialSection("customizer");
              setShowSettings(true);
            }}
            onToggleFollowFolder={() => setFollowFolder((f) => !f)}
            onEditRemoteFile={(entry, path) => {
              if (!activeTab) return;
              setEditingFile({
                entry,
                path,
                protocol: activeTab.protocol === "ftp" ? "ftp" : "sftp",
                tabId: activeTab.id,
              });
            }}
            onSftpAction={showToast}
            onChangeSftpPath={(newPath) => {
              if (!activeTab) return;
              setTabs((prev) => prev.map((t) => (t.id === activeTab.id ? { ...t, cwd: newPath } : t)));
            }}
            onCreateTunnel={async (t) => {
              const id = `tnl-${Date.now()}`;
              if (native) {
                try {
                  await rusttermIpc.upsertTunnel({
                    id,
                    name: t.name,
                    mode: t.mode,
                    local_bind: t.localBind,
                    remote_target: t.remoteTarget,
                    session_id: t.sessionId ?? null,
                  });
                } catch (e) {
                  showToast(`Tunnel save error: ${String(e)}`);
                  return;
                }
              }
              setTunnels((prev) => [...prev, { ...t, id, active: false }]);
              showToast(`Saved tunnel "${t.name}"`);
            }}
            onDeleteTunnel={async (id) => {
              if (native) {
                await rusttermIpc.deleteTunnel(id).catch((e) => showToast(String(e)));
              }
              setTunnels((prev) => prev.filter((t) => t.id !== id));
            }}
            onToggleTunnel={async (id) => {
              const target = tunnels.find((t) => t.id === id);
              if (!target || !native) return;
              try {
                if (target.active) {
                  await rusttermIpc.stopTunnel(id);
                } else {
                  const sshTab = tabs.find((t) => t.protocol === "ssh" && t.status === "connected");
                  if (!sshTab) {
                    showToast("Connect to an SSH session first to start this tunnel");
                    return;
                  }
                  const [rHost, rPortStr] = target.remoteTarget.split(":");
                  await rusttermIpc.startTunnel({
                    tunnelId: id,
                    sshTabId: sshTab.id,
                    mode: target.mode === "L" ? "local" : target.mode === "R" ? "remote" : "dynamic",
                    localBind: target.localBind,
                    remoteHost: rHost || undefined,
                    remotePort: rPortStr ? Number(rPortStr) : undefined,
                  });
                }
                setTunnels((prev) => prev.map((t) => (t.id === id ? { ...t, active: !t.active } : t)));
              } catch (err) {
                showToast(`Tunnel error: ${String(err)}`);
              }
            }}
            onCreateSnippet={async (sn) => {
              const id = `sn-${Date.now()}`;
              if (native) {
                try {
                  await rusttermIpc.upsertSnippet({ id, ...sn });
                } catch (e) {
                  showToast(`Snippet error: ${String(e)}`);
                  return;
                }
              }
              setSnippets((prev) => [...prev, { id, ...sn }]);
              showToast(`Saved snippet "${sn.name}"`);
            }}
            onUpdateSnippet={async (sn) => {
              if (native) {
                try {
                  await rusttermIpc.upsertSnippet(sn);
                } catch (e) {
                  showToast(`Snippet error: ${String(e)}`);
                  return;
                }
              }
              setSnippets((prev) => prev.map((item) => (item.id === sn.id ? sn : item)));
              showToast(`Updated snippet "${sn.name}"`);
            }}
            onDeleteSnippet={async (id) => {
              if (native) {
                await rusttermIpc.deleteSnippet(id).catch((e) => showToast(String(e)));
              }
              setSnippets((prev) => prev.filter((s) => s.id !== id));
            }}
            onRunSnippet={(cmd) => {
              if (multiExec) {
                if (activeMultiExecTargets.length === 0) {
                  showToast("Select at least one connected terminal tab in Multi-Execution");
                  return;
                }
                injectCommand(activeMultiExecTargets, cmd);
                showToast(
                  `Broadcast snippet to ${activeMultiExecTargets.length} selected terminal tab${activeMultiExecTargets.length === 1 ? "" : "s"}`
                );
              } else if (activeTab && isTerminalProtocol(activeTab.protocol) && activeTab.status === "connected") {
                injectCommand([activeTab.id], cmd);
              } else {
                showToast("Select or open a connected terminal tab first");
              }
            }}
            onNewMacro={() => setEditingMacro({ draft: null })}
            onEditMacro={(mac) => setEditingMacro({ draft: mac })}
            onDeleteMacro={async (id) => {
              if (native) {
                await rusttermIpc.deleteMacro(id).catch((e) => showToast(String(e)));
              }
              setMacros((prev) => prev.filter((m) => m.id !== id));
              showToast("Macro deleted");
            }}
            onRunMacro={(mac) => {
              const targetIds = multiExec
                ? activeMultiExecTargets
                : activeTab
                  ? [activeTab.id]
                  : [];
              triggerMacroRun(mac, targetIds);
            }}
            onCancelMacro={cancelActiveMacroRun}
            onStartRecordMacro={() => {
              if (!activeTab || !isTerminalProtocol(activeTab.protocol) || activeTab.status !== "connected") {
                showToast("Select a connected terminal tab to record a macro");
                return;
              }
              recordBufferRef.current = "";
              lastRecordTsRef.current = 0;
              setRecordedSteps([]);
              setRecordingTabId(activeTab.id);
              showToast(`Recording keystrokes on ${activeTab.title}...`);
            }}
            onToggleRecordDelays={() => setCaptureRecordDelays((v) => !v)}
            onStopRecordMacro={(save) => {
              const tail = recordBufferRef.current;
              const finalSteps: MacroStep[] = tail
                ? [...recordedSteps, { type: "send", payload: tail }]
                : [...recordedSteps];
              recordBufferRef.current = "";
              lastRecordTsRef.current = 0;
              setRecordingTabId(null);
              setRecordedSteps([]);
              if (!save) {
                showToast("Macro recording cancelled");
                return;
              }
              if (finalSteps.length === 0) {
                showToast("No keystrokes recorded");
                return;
              }
              setEditingMacro({
                draft: {
                  id: "",
                  name: "Recorded Macro",
                  category: "Recorded",
                  hotkey: null,
                  inter_step_delay_ms: 100,
                  steps: finalSteps,
                },
              });
            }}
            onToggleDaemon={async (id) => {
              const target = daemons.find((d) => d.id === id);
              if (!target || !native) return;
              try {
                if (target.running) {
                  await rusttermIpc.stopDaemon(target.kind);
                  setDaemons((prev) =>
                    prev.map((d) =>
                      d.id === id
                        ? {
                            ...d,
                            running: false,
                            ftpCredentials: null,
                            logs: [...d.logs, "[stopped] Daemon stopped"],
                          }
                        : d
                    )
                  );
                } else {
                  const started = await rusttermIpc.startDaemon(
                    target.kind,
                    `127.0.0.1:${target.port}`,
                    target.rootDir
                  );
                  const ftpCredentials =
                    started.username && started.one_time_password
                      ? { username: started.username, password: started.one_time_password }
                      : null;
                  setDaemons((prev) =>
                    prev.map((d) =>
                      d.id === id
                        ? {
                            ...d,
                            running: true,
                            ftpCredentials,
                            logs: [
                              ...d.logs,
                              `[started] Listening on ${started.bind_addr}`,
                            ],
                          }
                        : d
                    )
                  );
                }
              } catch (err) {
                showToast(`Daemon error: ${String(err)}`);
              }
            }}
            onCopyText={(label, value) => {
              navigator.clipboard?.writeText(value).catch(() => {});
              showToast(`${label} copied to clipboard`);
            }}
          />
        </aside>

        <main className="terminal-workspace">
          {splitMode === "1" && (
            <div className="pane-tabbar">
              {tabs.map((t) => (
                <div
                  key={t.id}
                  className={`term-tab ${t.id === activeTab?.id ? "active" : ""} ${multiExec && multiExecTargetIds.has(t.id) ? "multi-selected" : ""}`}
                  onClick={() => setActiveTabId(t.id)}
                >
                  <span
                    className={`dot ${
                      t.status === "disconnected"
                        ? "red"
                        : t.protocol === "local"
                          ? "cyan"
                          : "green"
                    }`}
                  />
                  <span>{t.title}</span>
                  <button
                    className="tab-close"
                    onClick={(e) => {
                      e.stopPropagation();
                      closeTab(t.id);
                    }}
                  >
                    <X size={12} />
                  </button>
                </div>
              ))}
              <button
                className="term-tab"
                style={{ background: "transparent" }}
                onClick={() => {
                  setEditingSession(null);
                  setShowNewSession(true);
                }}
                title="Open new session"
              >
                <Plus size={13} />
              </button>
            </div>
          )}

          <div className={`split-grid mode-${splitMode}`}>
            {tabs.map((paneTab) => {
              const isVisible = visiblePaneIds.has(paneTab.id);
              return (
                <div
                  key={paneTab.id}
                  className="terminal-pane"
                  style={{ display: isVisible ? "flex" : "none" }}
                  onClick={() => setActiveTabId(paneTab.id)}
                  onFocusCapture={() => setActiveTabId(paneTab.id)}
                >
                  {splitMode !== "1" && (
                    <div className="pane-tabbar">
                      <div
                        className={`term-tab ${paneTab.id === activeTab?.id ? "active" : ""} ${multiExec && multiExecTargetIds.has(paneTab.id) ? "multi-selected" : ""}`}
                      >
                        <span
                          className={`dot ${
                            paneTab.status === "disconnected"
                              ? "red"
                              : paneTab.protocol === "local"
                                ? "cyan"
                                : "green"
                          }`}
                        />
                        <span>{paneTab.title}</span>
                        <button
                          className="tab-close"
                          onClick={(e) => {
                            e.stopPropagation();
                            closeTab(paneTab.id);
                          }}
                        >
                          <X size={12} />
                        </button>
                      </div>
                    </div>
                  )}

                  {paneTab.protocol === "sftp" || paneTab.protocol === "ftp" ? (
                    <Suspense fallback={null}>
                      <FileBrowserView
                        tab={paneTab}
                        session={(() => {
                          const saved = sessions.find((s) => s.id === paneTab.sessionId);
                          if (!saved) return paneTab.sessionConfig;
                          return paneTab.sessionConfig?.password
                            ? { ...saved, password: paneTab.sessionConfig.password }
                            : saved;
                        })()}
                        onStatusChange={markTabStatus}
                        onCwdChange={(tabId, newCwd) => {
                          setTabs((prev) => prev.map((t) => (t.id === tabId ? { ...t, cwd: newCwd } : t)));
                        }}
                        onEditRemoteFile={(entry, path, protocol, tabId) =>
                          setEditingFile({ entry, path, protocol, tabId })
                        }
                        onScrubPassword={scrubTabPassword}
                        onNotify={showToast}
                      />
                    </Suspense>
                  ) : paneTab.protocol === "rdp" || paneTab.protocol === "vnc" || paneTab.protocol === "xdmcp" ? (
                    <Suspense fallback={null}>
                      <RemoteDesktopView
                        tab={paneTab}
                        session={(() => {
                          const saved = sessions.find((s) => s.id === paneTab.sessionId);
                          if (!saved) return paneTab.sessionConfig;
                          return paneTab.sessionConfig?.password
                            ? { ...saved, password: paneTab.sessionConfig.password }
                            : saved;
                        })()}
                        vaultUnlocked={vaultUnlocked}
                        clipboardHistory={clipboardHistory}
                        openRemoteCount={
                          tabs.filter((t) => t.protocol === "rdp" || t.protocol === "vnc").length
                        }
                        onRecordClipboard={recordClipboardHistory}
                        onStatusChange={markTabStatus}
                        onEditSession={(sess) => {
                          setEditingSession(sess);
                          setShowNewSession(true);
                        }}
                        onCopyText={(label, value) => {
                          navigator.clipboard?.writeText(value).catch(() => {});
                          showToast(`${label} copied to clipboard`);
                        }}
                        onScrubPassword={scrubTabPassword}
                        onNotify={showToast}
                      />
                    </Suspense>
                  ) : (
                    <TerminalView
                      tab={paneTab}
                      multiExec={multiExec && multiExecLiveSync && multiExecTargetIds.has(paneTab.id)}
                      multiExecTargetIds={activeMultiExecTargets}
                      fontSize={appSettings.font_size}
                      scrollback={appSettings.scrollback_lines}
                      copyOnSelect={appSettings.copy_on_select}
                      externalCommand={injectedByTab[paneTab.id] ?? null}
                      onReady={handleTerminalReady}
                      onCwdChange={handleTerminalCwdChange}
                      onClosed={handleTerminalClosed}
                      onRecordInput={handleRecordTerminalInput}
                      onBroadcastResult={handleTerminalBroadcastResult}
                    />
                  )}
                </div>
              );
            })}
          </div>
        </main>
      </div>

      <footer className="monitoring-bar">
        <div className="mon-group">
          {activeTab ? (
            <span style={{ color: activeTab.status === "connected" ? "var(--status-green)" : "var(--status-yellow)" }}>
              {activeTab.title} · {activeTab.status}
            </span>
          ) : (
            <span style={{ color: "var(--text-muted)" }}>No active session</span>
          )}
        </div>

        <div className="mon-group">
          <span style={{ color: "var(--accent-rust)" }}>
            Split: {splitMode.toUpperCase()}
          </span>
          {loggingEnabled && activeTab && (
            <span style={{ color: "var(--text-secondary)" }}>Log: {activeTab.logFile}</span>
          )}
          <span style={{ color: "var(--text-muted)" }}>
            {activeTab ? activeTab.hostLabel : "Idle"}
          </span>
        </div>
      </footer>

      {showNewSession && (
        <Suspense fallback={null}>
          <NewSessionModal
          key={editingSession?.id ?? "new"}
          folders={folders}
          savedSessions={sessions}
          editingSession={editingSession}
          onClose={() => {
            setShowNewSession(false);
            setEditingSession(null);
          }}
          onSave={async (newSess, connectNow) => {
            let savedDto: SessionSummaryDto | null = null;
            if (native) {
              try {
                savedDto = await rusttermIpc.upsertSession({
                  id: newSess.id,
                  folder_id: newSess.folderId,
                  name: newSess.name,
                  protocol: newSess.protocol === "local" ? "local_shell" : newSess.protocol,
                  host: newSess.host,
                  port: newSess.port,
                  username: newSess.username,
                  jump_host_id: newSess.jumpHostId ?? null,
                  auth_type: newSess.authType,
                  plaintext_secret: vaultUnlocked ? newSess.password : undefined,
                  legacy_compat: newSess.legacyCompat ?? false,
                  options_json: JSON.stringify({
                    keyPath: newSess.keyPath,
                    serialDevice: newSess.serialDevice,
                    baudRate: newSess.baudRate,
                    remotePath: newSess.remotePath,
                    rshLocalUser: newSess.rshLocalUser,
                    rshCommand: newSess.rshCommand,
                    rdpDomain: newSess.rdpDomain,
                    rdpResolution: newSess.rdpResolution,
                    rdpFullscreen: newSess.rdpFullscreen,
                    vncViewOnly: newSess.vncViewOnly,
                    clipboardSync: newSess.clipboardSync,
                    xdmcpMode: newSess.xdmcpMode,
                    xdmcpDisplay: newSess.xdmcpDisplay,
                    xdmcpResolution: newSess.xdmcpResolution,
                  }),
                });
              } catch (e) {
                showToast(`Save session warning: ${String(e)}`);
              }
            }
            const storedMeta: SessionConfig = savedDto
              ? mapSummaryToConfig(savedDto)
              : {
                  ...newSess,
                  password: undefined,
                  hasSecret: newSess.hasSecret || (vaultUnlocked && !!newSess.password),
                };
            setSessions((prev) => {
              const exists = prev.some((s) => s.id === storedMeta.id);
              return exists
                ? prev.map((s) => (s.id === storedMeta.id ? storedMeta : s))
                : [...prev, storedMeta];
            });
            setShowNewSession(false);
            setEditingSession(null);
            if (connectNow) {
              openSession(newSess);
            } else if (!vaultUnlocked && newSess.password) {
              showToast(`Saved "${storedMeta.name}" (unlock Vault to persist password)`);
            } else {
              showToast(`Saved "${storedMeta.name}"`);
            }
          }}
        />
        </Suspense>
      )}

      {!vaultUnlocked && !vaultModalDismissed && (
        <Suspense fallback={null}>
          <VaultUnlockModal
            initialized={vaultInitialized}
            onUnlock={async (pw) => {
              try {
                if (vaultInitialized) {
                  await rusttermIpc.vaultUnlock(pw);
                } else {
                  await rusttermIpc.vaultInit(pw);
                  setVaultInitialized(true);
                }
                setVaultUnlocked(true);
                setVaultModalDismissed(true);
                showToast("Vault unlocked (Argon2id + AES-256-GCM)");
              } catch (err) {
                showToast(`Vault error: ${String(err)}`);
              }
            }}
            onLocalOnly={() => {
              setVaultModalDismissed(true);
              showToast("Local-Only mode active (Vault remains locked)");
            }}
          />
        </Suspense>
      )}

      {hostKeyModal && (
        <Suspense fallback={null}>
          <HostKeyModal
            state={hostKeyModal}
            onTrust={() => {
              if (hostKeyModal?.kind === "tofu") {
                rusttermIpc
                  .respondHostKey(hostKeyModal.challengeId, hostKeyModal.tabId, true)
                  .catch(() => {});
                showToast(`Trusted ${hostKeyModal.hostPort} and saved to known_hosts`);
              }
              popHostKeyModal();
            }}
            onClose={() => {
              if (hostKeyModal?.kind === "tofu") {
                rusttermIpc
                  .respondHostKey(hostKeyModal.challengeId, hostKeyModal.tabId, false)
                  .catch(() => {});
              }
              popHostKeyModal();
            }}
          />
        </Suspense>
      )}

      {editingFile && (
        <Suspense fallback={null}>
          <RemoteEditorModal
            file={editingFile}
            onClose={() => setEditingFile(null)}
            onSaveUpload={async (path, filename, content, protocol, tabId) => {
              if (native) {
                try {
                  const fullPath =
                    path === "."
                      ? filename
                      : path === "/"
                        ? `/${filename}`
                        : `${path.replace(/\/$/, "")}/${filename}`;
                  if (protocol === "ftp") {
                    await rusttermIpc.ftpWriteText(tabId, fullPath, content);
                  } else {
                    await rusttermIpc.sftpWriteText(tabId, fullPath, content);
                  }
                } catch (e) {
                  showToast(`${protocol.toUpperCase()} upload error: ${String(e)}`);
                  return;
                }
              }
              setEditingFile(null);
              showToast(`Saved & uploaded ${filename} via ${protocol.toUpperCase()}`);
            }}
          />
        </Suspense>
      )}

      {editingMacro && (
        <Suspense fallback={null}>
          <MacroEditorModal
            initial={editingMacro.draft}
            onClose={() => setEditingMacro(null)}
            onSave={async (def) => {
              if (native) {
                await rusttermIpc.upsertMacro(def);
              }
              setMacros((prev) => {
                const exists = prev.some((m) => m.id === def.id);
                return exists ? prev.map((m) => (m.id === def.id ? def : m)) : [...prev, def];
              });
              setEditingMacro(null);
              showToast(`Saved macro "${def.name}"`);
            }}
          />
        </Suspense>
      )}

      {macroVarPrompt && (
        <Suspense fallback={null}>
          <MacroVarPromptModal
            macro={macroVarPrompt.macro}
            defaults={macroVarPrompt.defaults}
            targetCount={macroVarPrompt.targetTabIds.length}
            onClose={() => setMacroVarPrompt(null)}
            onConfirm={(vars) => {
              const { macro, targetTabIds } = macroVarPrompt;
              setLastMacroVars((prev) => ({ ...prev, ...vars }));
              setMacroVarPrompt(null);
              executeMacroRun(macro, targetTabIds, vars, targetTabIds.length > 1);
            }}
          />
        </Suspense>
      )}

      {showSettings && (
        <Suspense fallback={null}>
          <SettingsModal
            syntaxHighlight={syntaxHighlight}
            loggingEnabled={loggingEnabled}
            initialSection={settingsInitialSection}
            vaultUnlocked={vaultUnlocked}
            appSettings={appSettings}
            onSettingsUpdated={setAppSettings}
            onToggleHighlight={() => setSyntaxHighlight((v) => !v)}
            onToggleLogging={() => setLoggingEnabled((v) => !v)}
            onWorkspaceImported={refreshWorkspaceFromStore}
            onClose={() => setShowSettings(false)}
            onSaved={showToast}
          />
        </Suspense>
      )}

      {showToolsSuite && (
        <Suspense fallback={null}>
          <ToolsSuiteModal
            vaultUnlocked={vaultUnlocked}
            onClose={() => setShowToolsSuite(false)}
            onAddDiscoveredHost={async (ip, hostname) => {
              const added: SessionConfig = {
                id: `s-scan-${Date.now()}`,
                folderId: null,
                name: hostname,
                protocol: "ssh",
                host: ip,
                port: 22,
                username: "",
                authType: "password",
                legacyCompat: true,
                profile: "cisco",
                syntaxHighlight: true,
                loggingEnabled: true,
              };
              if (native) {
                await rusttermIpc
                  .upsertSession({
                    id: added.id,
                    name: added.name,
                    protocol: "ssh",
                    host: added.host,
                    port: 22,
                    auth_type: "password",
                    legacy_compat: true,
                  })
                  .catch(() => {});
              }
              setSessions((prev) => [...prev, added]);
              showToast(`Added ${ip} to Saved Sessions`);
            }}
            onNotify={showToast}
          />
        </Suspense>
      )}

      {toast && <div className="toast">{toast}</div>}
    </div>
  );
}
