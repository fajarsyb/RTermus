import { useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowLeftRight,
  FolderOpen,
  Layers,
  ListTree,
  Play,
  Plus,
  Server,
  Wrench,
  X,
} from "lucide-react";
import { ActionRibbon } from "./components/ActionRibbon";
import { LeftSidebar } from "./components/LeftSidebar";
import {
  HostKeyModal,
  NewSessionModal,
  RemoteEditorModal,
  VaultUnlockModal,
} from "./components/Modals";
import { SettingsModal, ToolsSuiteModal } from "./components/SettingsAndToolsModals";
import { TerminalView } from "./components/TerminalView";
import {
  INITIAL_DAEMONS,
  INITIAL_FOLDERS,
  INITIAL_SESSIONS,
  INITIAL_SNIPPETS,
  INITIAL_TUNNELS,
} from "./data/mockWorkspace";
import { isTauriRuntime, rusttermIpc, type SessionSummaryDto } from "./lib/ipc";
import type {
  AuthType,
  Folder,
  HostKeyModalState,
  Protocol,
  SessionConfig,
  SftpEntry,
  SidebarMode,
  SplitMode,
  TerminalTab,
} from "./types/rustterm";

function makeTabFromSession(s: SessionConfig): TerminalTab {
  const hostLabel =
    s.protocol === "ssh" || s.protocol === "telnet"
      ? `${s.host}:${s.port}`
      : s.protocol === "serial"
        ? s.serialDevice ?? "/dev/tty.usbserial"
        : "/bin/zsh";
  return {
    id: `tab-${s.id}-${Date.now()}`,
    sessionId: s.id,
    title: `${s.name} (${s.protocol.toUpperCase()})`,
    protocol: s.protocol,
    profile: s.profile,
    hostLabel,
    status: "connected",
    cwd: s.profile === "linux" ? "/etc/nginx/sites-enabled" : "~",
    logFile: `${s.name.replace(/[^a-zA-Z0-9_-]/g, "_")}.log`,
    latencyMs: s.protocol === "local" ? 1 : s.profile === "linux" ? 9 : 12,
    cpuPct: s.profile === "linux" ? 14 : 6,
    ramUsedGb: s.profile === "linux" ? 3.2 : 1.1,
    ramTotalGb: s.profile === "linux" ? 8.0 : 4.0,
    netDownMbps: s.profile === "linux" ? 1.4 : 0.3,
    netUpKbps: s.profile === "linux" ? 320 : 85,
  };
}

function mapSummaryToConfig(dto: SessionSummaryDto): SessionConfig {
  const proto: Protocol =
    dto.protocol === "local_shell"
      ? "local"
      : dto.protocol === "serial" || dto.protocol === "telnet"
        ? dto.protocol
        : "ssh";
  const auth: AuthType =
    dto.auth_type === "password" || dto.auth_type === "private_key" || dto.auth_type === "agent"
      ? dto.auth_type
      : "none";
  return {
    id: dto.id,
    folderId: dto.folder_id ?? "f-net",
    name: dto.name,
    protocol: proto,
    host: dto.host ?? undefined,
    port: dto.port ?? undefined,
    username: dto.username ?? undefined,
    jumpHost: dto.jump_host_id ?? undefined,
    authType: auth,
    profile: proto === "local" ? "local" : dto.legacy_compat ? "cisco" : "linux",
    syntaxHighlight: true,
    loggingEnabled: true,
  };
}

export function App() {
  const native = isTauriRuntime();

  const [folders, setFolders] = useState<Folder[]>(() => (native ? [] : INITIAL_FOLDERS));
  const [sessions, setSessions] = useState<SessionConfig[]>(() => (native ? [] : INITIAL_SESSIONS));
  const [tabs, setTabs] = useState<TerminalTab[]>(() =>
    native
      ? []
      : [
          makeTabFromSession(INITIAL_SESSIONS[3]),
          makeTabFromSession(INITIAL_SESSIONS[0]),
          makeTabFromSession(INITIAL_SESSIONS[5]),
        ]
  );
  const [activeTabId, setActiveTabId] = useState<string>(() => (native ? "" : tabs[0]?.id ?? ""));

  const [sidebarMode, setSidebarMode] = useState<SidebarMode>("sessions");
  const [splitMode, setSplitMode] = useState<SplitMode>(native ? "1" : "2v");
  const [multiExec, setMultiExec] = useState(false);
  const [syntaxHighlight, setSyntaxHighlight] = useState(true);
  const [loggingEnabled, setLoggingEnabled] = useState(true);
  const [followFolder, setFollowFolder] = useState(true);
  const [vaultUnlocked, setVaultUnlocked] = useState<boolean>(() => !native);
  const [vaultModalDismissed, setVaultModalDismissed] = useState<boolean>(() => !native);
  const [vaultInitialized, setVaultInitialized] = useState(false);

  const [tunnels, setTunnels] = useState(INITIAL_TUNNELS);
  const [snippets] = useState(INITIAL_SNIPPETS);
  const [daemons, setDaemons] = useState(INITIAL_DAEMONS);

  const [showNewSession, setShowNewSession] = useState(false);
  const [showSettings, setShowSettings] = useState(false);
  const [showToolsSuite, setShowToolsSuite] = useState(false);
  const [hostKeyQueue, setHostKeyQueue] = useState<Exclude<HostKeyModalState, null>[]>([]);
  const [editingFile, setEditingFile] = useState<{ entry: SftpEntry; path: string } | null>(null);
  const [toast, setToast] = useState<string | null>(null);

  const [injectedByTab, setInjectedByTab] = useState<Record<string, { seq: number; command: string }>>({});
  const pendingBackendOpenRef = useRef<Map<string, SessionConfig>>(new Map());

  const hostKeyModal: HostKeyModalState = hostKeyQueue[0] ?? null;

  const popHostKeyModal = () => {
    setHostKeyQueue((prev) => prev.slice(1));
  };

  const showToast = (msg: string) => {
    setToast(msg);
    window.setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 2800);
  };

  // Hydrate native Tauri v2 state & register event listeners with strict unmount guards (I8)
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

    // Queue one real backing local PTY tab on desktop startup (spawns once TerminalView listener is live)
    const bootSession: SessionConfig = {
      id: "local-boot",
      folderId: "root",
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
        showToast("Vault auto-locked · active sessions continue in background");
      })
      .then((u) => {
        if (cancelled) u();
        else cleanups.push(u);
      })
      .catch(() => {});

    rusttermIpc
      .onHostKeyPrompt((ev) => {
        if (cancelled) return;
        setHostKeyQueue((prev) => [
          ...prev,
          {
            kind: "tofu",
            tabId: ev.tab_id,
            hostPort: ev.host_port,
            keyType: ev.key_type,
            fingerprint: ev.fingerprint,
          },
        ]);
      })
      .then((u) => {
        if (cancelled) u();
        else cleanups.push(u);
      })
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
      .then((u) => {
        if (cancelled) u();
        else cleanups.push(u);
      })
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

  const spawnBackendForTab = (tabId: string, sess: SessionConfig, cols: number, rows: number) => {
    if (!native) return;
    if (sess.protocol === "local") {
      rusttermIpc
        .openLocalTab({
          tabId,
          cols,
          rows,
          syntaxHighlight,
          loggingEnabled,
        })
        .catch((e) => showToast(`Local PTY error: ${String(e)}`));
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
        .catch((e) => showToast(`Serial error: ${String(e)}`));
    } else if (sess.protocol === "telnet" && sess.host) {
      rusttermIpc
        .openTelnetTab({
          tabId,
          host: sess.host,
          port: sess.port ?? 23,
          syntaxHighlight,
        })
        .catch((e) => showToast(`Telnet error: ${String(e)}`));
    } else if (sess.protocol === "ssh" && sess.host) {
      rusttermIpc
        .openSshTab({
          tab_id: tabId,
          host: sess.host,
          port: sess.port ?? 22,
          username: sess.username ?? "root",
          private_key_path: sess.keyPath,
          use_agent: sess.authType === "agent",
          saved_session_id: sess.id,
          cols,
          rows,
          legacy_compat: sess.profile === "cisco",
          syntax_highlight: syntaxHighlight,
          logging_enabled: loggingEnabled,
        })
        .catch((e) => showToast(`SSH error: ${String(e)}`));
    }
  };

  const openSession = (sess: SessionConfig) => {
    const existing = tabs.find((t) => t.sessionId === sess.id);
    if (existing) {
      setActiveTabId(existing.id);
      if (sess.protocol === "ssh") setSidebarMode("sftp");
      return;
    }
    const newTab = makeTabFromSession(sess);
    if (native) {
      pendingBackendOpenRef.current.set(newTab.id, sess);
    }
    setTabs((prev) => [...prev, newTab]);
    setActiveTabId(newTab.id);

    if (sess.protocol === "ssh") {
      setSidebarMode("sftp");
      showToast(`Connecting to ${sess.name} · SFTP sidepane ready`);
    } else {
      showToast(`Opened ${newTab.title}`);
    }
  };

  const closeTab = (id: string) => {
    if (native) {
      rusttermIpc.tabClose(id).catch(() => {});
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

  const allTabIds = useMemo(() => tabs.map((t) => t.id), [tabs]);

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
            <span>RustTerm</span>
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
          <button className="menu-item" onClick={() => setShowSettings(true)}>Settings</button>
        </nav>
      </header>

      <ActionRibbon
        sidebarMode={sidebarMode}
        splitMode={splitMode}
        multiExec={multiExec}
        syntaxHighlight={syntaxHighlight}
        loggingEnabled={loggingEnabled}
        vaultUnlocked={vaultUnlocked}
        onNewSession={() => setShowNewSession(true)}
        onQuickLocal={() => {
          const local = sessions.find((s) => s.protocol === "local") ?? INITIAL_SESSIONS[5];
          openSession({ ...local, id: `local-${Date.now()}` });
        }}
        onSelectSidebar={setSidebarMode}
        onToggleMultiExec={() => {
          setMultiExec((m) => !m);
          showToast(!multiExec ? "Multi-Execution ON: commands broadcast to all open tabs" : "Multi-Execution OFF");
        }}
        onChangeSplit={setSplitMode}
        onToggleHighlight={() => setSyntaxHighlight((v) => !v)}
        onToggleLogging={() => setLoggingEnabled((v) => !v)}
        onToggleVault={() => {
          if (vaultUnlocked) {
            if (native) {
              rusttermIpc.vaultLock().catch(() => {});
            }
            setVaultUnlocked(false);
            setVaultModalDismissed(false);
          } else {
            // Require real authentication via modal instead of flipping unlocked directly (C7)
            setVaultModalDismissed(false);
          }
        }}
        onOpenToolsSuite={() => setShowToolsSuite(true)}
        onOpenSettings={() => setShowSettings(true)}
      />

      {multiExec && (
        <div className="multiexec-banner">
          <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
            <Layers size={14} />
            <strong>Multi-Execution Active:</strong> Input is broadcast to all {tabs.length} open tabs simultaneously.
          </span>
          <button className="btn btn-secondary" style={{ padding: "3px 10px", fontSize: 11 }} onClick={() => setMultiExec(false)}>
            Exit MultiExec
          </button>
        </div>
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
            daemons={daemons}
            onOpenSession={openSession}
            onNewSession={() => setShowNewSession(true)}
            onToggleFollowFolder={() => setFollowFolder((f) => !f)}
            onEditRemoteFile={(entry, path) => setEditingFile({ entry, path })}
            onSftpAction={showToast}
            onChangeSftpPath={(newPath) => {
              if (!activeTab) return;
              setTabs((prev) => prev.map((t) => (t.id === activeTab.id ? { ...t, cwd: newPath } : t)));
            }}
            onToggleTunnel={async (id) => {
              const target = tunnels.find((t) => t.id === id);
              if (!target) return;
              if (native) {
                try {
                  if (target.active) {
                    await rusttermIpc.stopTunnel(id);
                  } else {
                    const sshTab = tabs.find((t) => t.protocol === "ssh");
                    if (!sshTab) {
                      showToast("Open an SSH tab first to bind this tunnel");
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
                } catch (err) {
                  showToast(`Tunnel error: ${String(err)}`);
                  return;
                }
              }
              setTunnels((prev) => prev.map((t) => (t.id === id ? { ...t, active: !t.active } : t)));
            }}
            onRunSnippet={(cmd) => {
              if (multiExec) {
                injectCommand(allTabIds, cmd);
                showToast(`Broadcast snippet to ${tabs.length} tabs`);
              } else if (activeTab) {
                injectCommand([activeTab.id], cmd);
              }
            }}
            onToggleDaemon={async (id) => {
              const target = daemons.find((d) => d.id === id);
              if (!target) return;
              const nameLower = target.name.toLowerCase();
              const kind = nameLower.includes("tftp")
                ? "tftp"
                : nameLower.includes("http")
                  ? "http"
                  : nameLower.includes("ftp")
                    ? "ftp"
                    : "syslog";

              if (native) {
                try {
                  if (target.running) {
                    await rusttermIpc.stopDaemon(kind);
                  } else {
                    await rusttermIpc.startDaemon(kind, `127.0.0.1:${target.port}`, target.rootDir);
                  }
                } catch (err) {
                  showToast(`Daemon error: ${String(err)}`);
                  return;
                }
              }

              setDaemons((prev) =>
                prev.map((d) =>
                  d.id === id
                    ? {
                        ...d,
                        running: !d.running,
                        logs: [
                          ...d.logs,
                          !d.running
                            ? `[Now] ${d.name} started on ${d.protocol} :${d.port}`
                            : `[Now] ${d.name} stopped`,
                        ],
                      }
                    : d
                )
              );
            }}
            onTriggerDemoHostKey={(kind) => {
              if (native) {
                showToast("Host key verification runs automatically on live SSH connections");
                return;
              }
              if (kind === "tofu") {
                setHostKeyQueue((prev) => [
                  ...prev,
                  {
                    kind: "tofu",
                    session: sessions[0],
                    hostPort: "10.0.0.1:22",
                    keyType: "ssh-ed25519",
                    fingerprint: "SHA256:9xK4mP2vL8qR7tN3wB6yH1jD5fC0aE8uI4oZ2sV1cX",
                  },
                ]);
              } else {
                setHostKeyQueue((prev) => [
                  ...prev,
                  {
                    kind: "mitm",
                    hostPort: "10.0.0.1:22",
                    expected: "SHA256:9xK4mP2vL8qR7tN3wB6yH1jD5fC0aE8uI4oZ2sV1cX",
                    actual: "SHA256:FF92aB7cE1kM0pQ8xZ4vL3nR9tY2wK5mP1dH8jC4xQ",
                  },
                ]);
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
                  className={`term-tab ${t.id === activeTab?.id ? "active" : ""} ${multiExec ? "multi-selected" : ""}`}
                  onClick={() => setActiveTabId(t.id)}
                >
                  <span className={`dot ${t.protocol === "local" ? "cyan" : "green"}`} />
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
                onClick={() => setShowNewSession(true)}
                title="Open new session"
              >
                <Plus size={13} />
              </button>
            </div>
          )}

          {/* Keep all open tabs mounted (hide inactive panes with CSS) so scrollback is never destroyed (I8) */}
          <div className={`split-grid mode-${splitMode}`}>
            {tabs.map((paneTab) => {
              const isVisible = visiblePaneIds.has(paneTab.id);
              return (
                <div
                  key={paneTab.id}
                  className="terminal-pane"
                  style={{ display: isVisible ? "flex" : "none" }}
                  onClick={() => setActiveTabId(paneTab.id)}
                >
                  {splitMode !== "1" && (
                    <div className="pane-tabbar">
                      <div
                        className={`term-tab ${paneTab.id === activeTab?.id ? "active" : ""} ${multiExec ? "multi-selected" : ""}`}
                      >
                        <span className={`dot ${paneTab.protocol === "local" ? "cyan" : "green"}`} />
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

                  <TerminalView
                    tab={paneTab}
                    syntaxHighlight={syntaxHighlight}
                    multiExec={multiExec}
                    multiExecTargetIds={allTabIds}
                    externalCommand={injectedByTab[paneTab.id] ?? null}
                    onReady={(tabId, cols, rows) => {
                      const pending = pendingBackendOpenRef.current.get(tabId);
                      if (pending) {
                        pendingBackendOpenRef.current.delete(tabId);
                        spawnBackendForTab(tabId, pending, cols, rows);
                      }
                    }}
                    onCwdChange={(tabId, newCwd) => {
                      if (!followFolder) return;
                      setTabs((prev) => prev.map((t) => (t.id === tabId ? { ...t, cwd: newCwd } : t)));
                    }}
                    onCommandSubmitted={(sourceTabId, command) => {
                      if (!multiExec || native) return;
                      const others = tabs.filter((t) => t.id !== sourceTabId).map((t) => t.id);
                      if (others.length > 0) injectCommand(others, command);
                    }}
                  />
                </div>
              );
            })}
          </div>
        </main>
      </div>

      <footer className="monitoring-bar">
        <div className="mon-group">
          {activeTab ? (
            activeTab.profile === "linux" ? (
              <>
                <span style={{ color: "var(--status-green)" }}>
                  {activeTab.title.replace(/\s*\(.*\)$/, "")} · CPU: {activeTab.cpuPct}%
                </span>
                <span style={{ color: "var(--status-cyan)" }}>
                  RAM: {activeTab.ramUsedGb} / {activeTab.ramTotalGb} GB
                </span>
                <span style={{ color: "var(--text-secondary)" }}>
                  NET: ↓ {activeTab.netDownMbps} MB/s ↑ {activeTab.netUpKbps} KB/s
                </span>
              </>
            ) : (
              <span style={{ color: "var(--status-green)" }}>
                {activeTab.title} · {activeTab.status}
              </span>
            )
          ) : (
            <span style={{ color: "var(--text-muted)" }}>No active session</span>
          )}
        </div>

        <div className="mon-group">
          <span style={{ color: "var(--accent-rust)" }}>
            Split: {splitMode.toUpperCase()} {activeTab?.protocol === "ssh" ? "· SFTP Synced" : ""}
          </span>
          {loggingEnabled && activeTab && (
            <span style={{ color: "var(--text-secondary)" }}>Log: {activeTab.logFile}</span>
          )}
          <span style={{ color: "var(--text-muted)" }}>
            {activeTab ? `${activeTab.hostLabel} · ${activeTab.latencyMs} ms` : "Idle"}
          </span>
        </div>
      </footer>

      {showNewSession && (
        <NewSessionModal
          folders={folders}
          onClose={() => setShowNewSession(false)}
          onSave={async (newSess) => {
            if (native) {
              try {
                await rusttermIpc.upsertSession({
                  id: newSess.id,
                  folder_id: folders.some((f) => f.id === newSess.folderId) ? newSess.folderId : null,
                  name: newSess.name,
                  protocol: newSess.protocol === "local" ? "local_shell" : newSess.protocol,
                  host: newSess.host,
                  port: newSess.port,
                  username: newSess.username,
                  auth_type: newSess.authType,
                  legacy_compat: newSess.profile === "cisco",
                  options_json: JSON.stringify({ keyPath: newSess.keyPath }),
                });
              } catch (e) {
                showToast(`Save session error: ${String(e)}`);
              }
            }
            setSessions((prev) => [...prev, newSess]);
            setShowNewSession(false);
            // Never fabricate a fake TOFU fingerprint in Tauri runtime — let real backend handshake prompt!
            openSession(newSess);
          }}
        />
      )}

      {!vaultUnlocked && !vaultModalDismissed && (
        <VaultUnlockModal
          onUnlock={async (pw) => {
            if (native) {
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
            } else {
              setVaultUnlocked(true);
              setVaultModalDismissed(true);
              showToast("Vault unlocked (AES-256-GCM)");
            }
          }}
          onLocalOnly={() => {
            // Dismiss overlay WITHOUT falsely setting vaultUnlocked = true (C7)
            setVaultModalDismissed(true);
            showToast("Running in Local-Only mode (Vault remains locked)");
          }}
        />
      )}

      <HostKeyModal
        state={hostKeyModal}
        onTrust={() => {
          if (hostKeyModal?.kind === "tofu") {
            if (native && hostKeyModal.tabId) {
              rusttermIpc.respondHostKey(hostKeyModal.tabId, true).catch(() => {});
            } else if (hostKeyModal.session) {
              openSession(hostKeyModal.session);
            }
            showToast(`Trusted ${hostKeyModal.hostPort} and saved to known_hosts`);
          }
          popHostKeyModal();
        }}
        onClose={() => {
          if (native && hostKeyModal?.kind === "tofu" && hostKeyModal.tabId) {
            rusttermIpc.respondHostKey(hostKeyModal.tabId, false).catch(() => {});
          }
          popHostKeyModal();
        }}
      />

      <RemoteEditorModal
        file={editingFile}
        onClose={() => setEditingFile(null)}
        onSaveUpload={async (path, filename, content) => {
          if (native && activeTab?.protocol === "ssh") {
            try {
              const fullPath = `${path.replace(/\/$/, "")}/${filename}`;
              await rusttermIpc.sftpWriteText(activeTab.id, fullPath, content);
            } catch (e) {
              showToast(`SFTP upload error: ${String(e)}`);
              return;
            }
          }
          setEditingFile(null);
          showToast(`Saved & uploaded ${path}/${filename} via SFTP`);
        }}
      />

      {showSettings && (
        <SettingsModal
          syntaxHighlight={syntaxHighlight}
          loggingEnabled={loggingEnabled}
          onToggleHighlight={() => setSyntaxHighlight((v) => !v)}
          onToggleLogging={() => setLoggingEnabled((v) => !v)}
          onClose={() => setShowSettings(false)}
          onSaved={showToast}
        />
      )}

      {showToolsSuite && (
        <ToolsSuiteModal
          onClose={() => setShowToolsSuite(false)}
          onAddDiscoveredHost={(ip, hostname) => {
            const added: SessionConfig = {
              id: `s-scan-${Date.now()}`,
              folderId: folders[0]?.id ?? "f-net",
              name: hostname,
              protocol: "ssh",
              host: ip,
              port: 22,
              username: "netadmin",
              authType: "private_key",
              profile: "cisco",
              syntaxHighlight: true,
              loggingEnabled: true,
            };
            setSessions((prev) => [...prev, added]);
            showToast(`Added ${hostname} (${ip}) to Sessions`);
          }}
          onNotify={showToast}
        />
      )}

      {toast && <div className="toast">{toast}</div>}
    </div>
  );
}
