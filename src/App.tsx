import { useEffect, useMemo, useState } from "react";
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
import { isTauriRuntime, rusttermIpc } from "./lib/ipc";
import {
  INITIAL_DAEMONS,
  INITIAL_FOLDERS,
  INITIAL_SESSIONS,
  INITIAL_SNIPPETS,
  INITIAL_TUNNELS,
} from "./data/mockWorkspace";
import type {
  HostKeyModalState,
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
    logFile: `${s.name.replace(/[^a-zA-Z0-9_-]/g, "_")}_20261204.log`,
    latencyMs: s.protocol === "local" ? 1 : s.profile === "linux" ? 9 : 12,
    cpuPct: s.profile === "linux" ? 14 : 6,
    ramUsedGb: s.profile === "linux" ? 3.2 : 1.1,
    ramTotalGb: s.profile === "linux" ? 8.0 : 4.0,
    netDownMbps: s.profile === "linux" ? 1.4 : 0.3,
    netUpKbps: s.profile === "linux" ? 320 : 85,
  };
}

export function App() {
  const [folders] = useState(INITIAL_FOLDERS);
  const [sessions, setSessions] = useState(INITIAL_SESSIONS);
  const [tabs, setTabs] = useState<TerminalTab[]>(() => [
    makeTabFromSession(INITIAL_SESSIONS[3]), // prod-api-01 (SSH Linux)
    makeTabFromSession(INITIAL_SESSIONS[0]), // SW-Core-01 (SSH Cisco)
    makeTabFromSession(INITIAL_SESSIONS[5]), // macOS zsh (Local PTY)
  ]);
  const [activeTabId, setActiveTabId] = useState<string>(() => tabs[0]?.id ?? "");

  const [sidebarMode, setSidebarMode] = useState<SidebarMode>("sessions");
  const [splitMode, setSplitMode] = useState<SplitMode>("2v");
  const [multiExec, setMultiExec] = useState(false);
  const [syntaxHighlight, setSyntaxHighlight] = useState(true);
  const [loggingEnabled, setLoggingEnabled] = useState(true);
  const [followFolder, setFollowFolder] = useState(true);
  const [vaultUnlocked, setVaultUnlocked] = useState(true);

  const [tunnels, setTunnels] = useState(INITIAL_TUNNELS);
  const [snippets] = useState(INITIAL_SNIPPETS);
  const [daemons, setDaemons] = useState(INITIAL_DAEMONS);

  const [showNewSession, setShowNewSession] = useState(false);
  const [showSettings, setShowSettings] = useState(false);
  const [showToolsSuite, setShowToolsSuite] = useState(false);
  const [hostKeyModal, setHostKeyModal] = useState<HostKeyModalState>(null);
  const [editingFile, setEditingFile] = useState<{ entry: SftpEntry; path: string } | null>(null);
  const [toast, setToast] = useState<string | null>(null);

  const [injectedByTab, setInjectedByTab] = useState<Record<string, { seq: number; command: string }>>({});
  const [vaultInitialized, setVaultInitialized] = useState(true);

  const showToast = (msg: string) => {
    setToast(msg);
    window.setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 2800);
  };

  // Subscribe to native Tauri v2 backend events when running in desktop shell
  useEffect(() => {
    if (!isTauriRuntime()) return;

    rusttermIpc
      .vaultStatus()
      .then((st) => {
        setVaultInitialized(st.initialized);
        setVaultUnlocked(st.unlocked);
      })
      .catch(() => {});

    const cleanups: Array<() => void> = [];
    rusttermIpc
      .onVaultLocked(() => {
        setVaultUnlocked(false);
        showToast("Vault auto-locked · active sessions continue in background");
      })
      .then((u) => cleanups.push(u))
      .catch(() => {});

    rusttermIpc
      .onHostKeyPrompt((ev) => {
        setHostKeyModal({
          kind: "tofu",
          tabId: ev.tab_id,
          hostPort: ev.host_port,
          keyType: ev.key_type,
          fingerprint: ev.fingerprint,
        });
      })
      .then((u) => cleanups.push(u))
      .catch(() => {});

    rusttermIpc
      .onHostKeyMismatch((ev) => {
        setHostKeyModal({
          kind: "mitm",
          tabId: ev.tab_id,
          hostPort: ev.host_port,
          expected: ev.expected,
          actual: ev.actual,
        });
      })
      .then((u) => cleanups.push(u))
      .catch(() => {});

    return () => {
      for (const fn of cleanups) fn();
    };
  }, []);

  const activeTab = useMemo(
    () => tabs.find((t) => t.id === activeTabId) ?? tabs[0] ?? null,
    [tabs, activeTabId]
  );

  const openSession = (sess: SessionConfig) => {
    const existing = tabs.find((t) => t.sessionId === sess.id);
    if (existing) {
      setActiveTabId(existing.id);
      if (sess.protocol === "ssh") setSidebarMode("sftp");
      return;
    }
    const newTab = makeTabFromSession(sess);
    setTabs((prev) => [...prev, newTab]);
    setActiveTabId(newTab.id);

    if (isTauriRuntime()) {
      if (sess.protocol === "local") {
        rusttermIpc
          .openLocalTab({
            tabId: newTab.id,
            syntaxHighlight,
            loggingEnabled,
          })
          .catch((e) => showToast(`Local PTY error: ${String(e)}`));
      } else if (sess.protocol === "telnet" && sess.host) {
        rusttermIpc
          .openTelnetTab({
            tabId: newTab.id,
            host: sess.host,
            port: sess.port ?? 23,
            syntaxHighlight,
          })
          .catch((e) => showToast(`Telnet error: ${String(e)}`));
      } else if (sess.protocol === "ssh" && sess.host) {
        rusttermIpc
          .openSshTab({
            tab_id: newTab.id,
            host: sess.host,
            port: sess.port ?? 22,
            username: sess.username ?? "root",
            private_key_path: sess.keyPath,
            saved_session_id: sess.id,
            syntax_highlight: syntaxHighlight,
            logging_enabled: loggingEnabled,
          })
          .catch((e) => showToast(`SSH error: ${String(e)}`));
      }
    }

    if (sess.protocol === "ssh") {
      setSidebarMode("sftp");
      showToast(`Connected to ${sess.name} · SFTP sidepane synced`);
    } else {
      showToast(`Opened ${newTab.title}`);
    }
  };

  const closeTab = (id: string) => {
    if (isTauriRuntime()) {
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

  const visiblePanes: TerminalTab[] = useMemo(() => {
    if (tabs.length === 0) return [];
    if (splitMode === "1") return activeTab ? [activeTab] : [tabs[0]];
    const maxCount = splitMode === "4" ? 4 : 2;
    const ordered = activeTab
      ? [activeTab, ...tabs.filter((t) => t.id !== activeTab.id)]
      : tabs;
    return ordered.slice(0, maxCount);
  }, [tabs, activeTab, splitMode]);

  return (
    <div className="app-shell">
      {/* 1. Window Title & Menu Bar */}
      <header className="window-titlebar">
        <div className="titlebar-left">
          <div className="traffic-lights">
            <span className="traffic-dot" style={{ background: "#ff5f56" }} />
            <span className="traffic-dot" style={{ background: "#ffbd2e" }} />
            <span className="traffic-dot" style={{ background: "#27c93f" }} />
          </div>
          <div className="app-title">
            <span className="brand-dot" />
            <span>RustTerm</span>
            <span className="version-tag">v0.1 MVP</span>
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

      {/* 2. MobaXterm Action Ribbon Toolbar */}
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
          if (isTauriRuntime() && vaultUnlocked) {
            rusttermIpc.vaultLock().catch(() => {});
          }
          setVaultUnlocked((v) => !v);
        }}
        onOpenToolsSuite={() => setShowToolsSuite(true)}
        onOpenSettings={() => setShowSettings(true)}
      />

      {/* Multi-Execution Safety Banner (FR-304) */}
      {multiExec && (
        <div className="multiexec-banner">
          <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
            <Layers size={14} />
            <strong>Multi-Execution Active:</strong> Commands submitted in any terminal are broadcast to all {tabs.length} open tabs simultaneously.
          </span>
          <button className="btn btn-secondary" style={{ padding: "3px 10px", fontSize: 11 }} onClick={() => setMultiExec(false)}>
            Exit MultiExec
          </button>
        </div>
      )}

      {/* 3. Main Workspace Body */}
      <div className="workspace-body">
        {/* 3a. Far-Left Vertical Activity Rail */}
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

        {/* 3b. Collapsible Left Sidebar */}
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
            onToggleTunnel={(id) => {
              setTunnels((prev) =>
                prev.map((t) => (t.id === id ? { ...t, active: !t.active } : t))
              );
            }}
            onRunSnippet={(cmd) => {
              if (multiExec) {
                injectCommand(tabs.map((t) => t.id), cmd);
                showToast(`Broadcast snippet to ${tabs.length} tabs`);
              } else if (activeTab) {
                injectCommand([activeTab.id], cmd);
              }
            }}
            onToggleDaemon={(id) => {
              const target = daemons.find((d) => d.id === id);
              if (target && isTauriRuntime()) {
                const kind = target.name.toLowerCase().includes("tftp")
                  ? "tftp"
                  : target.name.toLowerCase().includes("http")
                    ? "http"
                    : "syslog";
                if (target.running) {
                  rusttermIpc.stopDaemon(kind).catch((e) => showToast(String(e)));
                } else {
                  rusttermIpc
                    .startDaemon(kind, `127.0.0.1:${target.port}`, target.rootDir)
                    .catch((e) => showToast(`Daemon bind error: ${String(e)}`));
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
              if (kind === "tofu") {
                setHostKeyModal({
                  kind: "tofu",
                  session: sessions[0],
                  hostPort: "10.0.0.1:22",
                  keyType: "ssh-ed25519",
                  fingerprint: "SHA256:9xK4mP2vL8qR7tN3wB6yH1jD5fC0aE8uI4oZ2sV1cX",
                });
              } else {
                setHostKeyModal({
                  kind: "mitm",
                  hostPort: "10.0.0.1:22",
                  expected: "SHA256:9xK4mP2vL8qR7tN3wB6yH1jD5fC0aE8uI4oZ2sV1cX",
                  actual: "SHA256:FF92aB7cE1kM0pQ8xZ4vL3nR9tY2wK5mP1dH8jC4xQ",
                });
              }
            }}
            onCopyText={(label, value) => {
              navigator.clipboard?.writeText(value).catch(() => {});
              showToast(`${label} copied to clipboard`);
            }}
          />
        </aside>

        {/* 3c. Central Terminal Workspace (Tabs + Split Panes) */}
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

          <div className={`split-grid mode-${splitMode}`}>
            {visiblePanes.map((paneTab) => (
              <div
                key={paneTab.id}
                className="terminal-pane"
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
                  externalCommand={injectedByTab[paneTab.id] ?? null}
                  onCwdChange={(tabId, newCwd) => {
                    if (!followFolder) return;
                    setTabs((prev) => prev.map((t) => (t.id === tabId ? { ...t, cwd: newCwd } : t)));
                  }}
                  onCommandSubmitted={(sourceTabId, command) => {
                    if (!multiExec) return;
                    const others = tabs.filter((t) => t.id !== sourceTabId).map((t) => t.id);
                    if (others.length > 0) injectCommand(others, command);
                  }}
                />
              </div>
            ))}
          </div>
        </main>
      </div>

      {/* 4. Bottom Remote Monitoring & Status Bar */}
      <footer className="monitoring-bar">
        <div className="mon-group">
          {activeTab ? (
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

      {/* Modals */}
      {showNewSession && (
        <NewSessionModal
          folders={folders}
          onClose={() => setShowNewSession(false)}
          onSave={(newSess) => {
            setSessions((prev) => [...prev, newSess]);
            setShowNewSession(false);
            if (newSess.protocol === "ssh") {
              setHostKeyModal({
                kind: "tofu",
                session: newSess,
                hostPort: `${newSess.host}:${newSess.port}`,
                keyType: "ssh-ed25519",
                fingerprint: "SHA256:7mQ2xL9pR4vN8cK1wB5yH3jD6fT0aE2uI9oZ4sV8mP",
              });
            } else {
              openSession(newSess);
            }
          }}
        />
      )}

      {!vaultUnlocked && (
        <VaultUnlockModal
          onUnlock={async (pw) => {
            if (isTauriRuntime()) {
              try {
                if (vaultInitialized) {
                  await rusttermIpc.vaultUnlock(pw);
                } else {
                  await rusttermIpc.vaultInit(pw);
                  setVaultInitialized(true);
                }
                setVaultUnlocked(true);
                showToast("Vault unlocked (Argon2id + AES-256-GCM)");
              } catch (err) {
                showToast(`Vault error: ${String(err)}`);
              }
            } else {
              setVaultUnlocked(true);
              showToast("Vault unlocked (AES-256-GCM)");
            }
          }}
          onLocalOnly={() => {
            setVaultUnlocked(true);
            showToast("Running in Local-Only mode");
          }}
        />
      )}

      <HostKeyModal
        state={hostKeyModal}
        onTrust={() => {
          if (hostKeyModal?.kind === "tofu") {
            if (isTauriRuntime() && hostKeyModal.tabId) {
              rusttermIpc.respondHostKey(hostKeyModal.tabId, true).catch(() => {});
            } else if (hostKeyModal.session) {
              openSession(hostKeyModal.session);
            }
            showToast(`Trusted ${hostKeyModal.hostPort} and saved to known_hosts`);
          }
          setHostKeyModal(null);
        }}
        onClose={() => {
          if (isTauriRuntime() && hostKeyModal?.kind === "tofu" && hostKeyModal.tabId) {
            rusttermIpc.respondHostKey(hostKeyModal.tabId, false).catch(() => {});
          }
          setHostKeyModal(null);
        }}
      />

      <RemoteEditorModal
        file={editingFile}
        onClose={() => setEditingFile(null)}
        onSaveUpload={(path, filename) => {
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
              folderId: "f-net",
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
