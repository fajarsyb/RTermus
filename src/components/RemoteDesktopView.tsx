import { useEffect, useState } from "react";
import {
  Activity,
  Copy,
  ExternalLink,
  Monitor,
  Pencil,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import {
  isTauriRuntime,
  rusttermIpc,
  type RemoteClientStatusDto,
  type RemoteProbeResultDto,
  type X11EnvDto,
} from "../lib/ipc";
import type { ConnectionStatus, SessionConfig, TerminalTab } from "../types/rustterm";

interface RemoteDesktopViewProps {
  tab: TerminalTab;
  session?: SessionConfig;
  onStatusChange: (tabId: string, status: ConnectionStatus) => void;
  onEditSession: (session: SessionConfig) => void;
  onCopyText: (label: string, value: string) => void;
  onNotify: (msg: string) => void;
}

export function RemoteDesktopView({
  tab,
  session,
  onStatusChange,
  onEditSession,
  onCopyText,
  onNotify,
}: RemoteDesktopViewProps) {
  const cfg = session ?? tab.sessionConfig;
  const protocol = (tab.protocol === "vnc" || tab.protocol === "xdmcp" ? tab.protocol : "rdp") as
    | "rdp"
    | "vnc"
    | "xdmcp";
  const defaultPort = protocol === "rdp" ? 3389 : protocol === "vnc" ? 5900 : 177;
  const port = cfg?.port ?? defaultPort;

  const [probing, setProbing] = useState(false);
  const [probeResult, setProbeResult] = useState<RemoteProbeResultDto | null>(null);
  const [probeError, setProbeError] = useState<string | null>(null);
  const [commandPreview, setCommandPreview] = useState<string>("");
  const [launchFeedback, setLaunchFeedback] = useState<{ ok: boolean; text: string } | null>(null);
  const [clientStatus, setClientStatus] = useState<RemoteClientStatusDto | null>(null);
  const [x11Env, setX11Env] = useState<X11EnvDto | null>(null);

  const buildLaunchPayload = (dryRun: boolean) => ({
    protocol,
    host: cfg?.host,
    port,
    username: cfg?.username,
    domain: cfg?.rdpDomain,
    resolution: protocol === "xdmcp" ? cfg?.xdmcpResolution : cfg?.rdpResolution,
    fullscreen: cfg?.rdpFullscreen ?? false,
    view_only: cfg?.vncViewOnly ?? false,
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
    onStatusChange(tab.id, "connecting");
    try {
      const res = await rusttermIpc.probeRemoteDesktop({
        protocol,
        host: cfg?.host,
        port,
        xdmcpMode: cfg?.xdmcpMode ?? "query",
        timeoutMs: 3500,
      });
      setProbeResult(res);
      onStatusChange(tab.id, res.reachable ? "connected" : "disconnected");
    } catch (err) {
      setProbeResult(null);
      setProbeError(String(err));
      onStatusChange(tab.id, "disconnected");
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
  }, [tab.id, cfg?.host, port, cfg?.xdmcpMode, cfg?.rdpResolution, cfg?.rdpFullscreen, cfg?.vncViewOnly]);

  const handleLaunch = async () => {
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

  return (
    <div className="protocol-view" style={{ padding: 20, gap: 16, overflowY: "auto" }}>
      <div className="rdp-hero-card">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 12, flexWrap: "wrap" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            <div className="rdp-icon-box">
              <Monitor size={20} color="#f97316" />
            </div>
            <div>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <h2 style={{ fontSize: 16, fontWeight: 700 }}>{cfg?.name ?? tab.title}</h2>
                <span className={`proto-badge ${protocol}`}>{protocol.toUpperCase()}</span>
              </div>
              <div className="mono" style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 2 }}>
                {protocol === "xdmcp" && (cfg?.xdmcpMode ?? "query") === "broadcast"
                  ? `UDP Broadcast :${port} · Display ${cfg?.xdmcpDisplay ?? ":1"}`
                  : `${cfg?.username ? `${cfg.username}@` : ""}${cfg?.host ?? ""}:${port}`}
              </div>
            </div>
          </div>

          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button className="btn btn-primary" onClick={handleLaunch}>
              <ExternalLink size={13} /> Launch {protocol.toUpperCase()} Client
            </button>
            <button className="btn btn-secondary" onClick={runProbe} disabled={probing}>
              <RefreshCw size={13} /> {probing ? "Probing..." : "Test Connection"}
            </button>
            {cfg && (
              <button className="btn btn-secondary" onClick={() => onEditSession(cfg)}>
                <Pencil size={13} /> Edit
              </button>
            )}
          </div>
        </div>

        {clientStatus && !clientStatus.installed && (
          <div
            style={{
              padding: "10px 12px",
              borderRadius: 6,
              background: "var(--status-yellow-soft)",
              border: "1px solid var(--status-yellow)",
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              gap: 10,
              flexWrap: "wrap",
            }}
          >
            <div style={{ fontSize: 11, color: "var(--status-yellow)" }}>
              <strong>Native {clientStatus.protocol} client not installed.</strong>{" "}
              {clientStatus.install_hint && (
                <span className="mono">Install: {clientStatus.install_hint}</span>
              )}
            </div>
            {clientStatus.install_hint && (
              <button
                className="btn btn-secondary"
                style={{ padding: "4px 10px", fontSize: 11 }}
                onClick={() => onCopyText("Install command", clientStatus.install_hint)}
              >
                <Copy size={11} /> Copy Install Command
              </button>
            )}
          </div>
        )}

        {launchFeedback && (
          <div
            className="mono"
            style={{
              padding: "10px 12px",
              borderRadius: 6,
              background: "var(--bg-terminal)",
              border: `1px solid ${launchFeedback.ok ? "var(--border-subtle)" : "var(--status-red)"}`,
              fontSize: 11,
              color: launchFeedback.ok ? "var(--status-cyan)" : "var(--status-red)",
            }}
          >
            {launchFeedback.text}
          </div>
        )}
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 14 }}>
        <div className="rdp-panel-card">
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 10 }}>
            <Activity size={14} color="#38bdf8" />
            <span style={{ fontSize: 12, fontWeight: 700 }}>Live Protocol Probe</span>
          </div>

          {probing ? (
            <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              Running {protocol.toUpperCase()} handshake probe...
            </div>
          ) : probeResult ? (
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              <div style={{ display: "flex", alignItems: "center", gap: 6, color: "var(--status-green)", fontSize: 12, fontWeight: 600 }}>
                <ShieldCheck size={14} />
                <span>{probeResult.summary}</span>
              </div>
              <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                {probeResult.details.map((line, i) => (
                  <div key={i} className="mono" style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                    {line}
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              <div style={{ display: "flex", alignItems: "center", gap: 6, color: "var(--status-yellow)", fontSize: 12, fontWeight: 600 }}>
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

        <div className="rdp-panel-card">
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 10 }}>
            <span style={{ fontSize: 12, fontWeight: 700 }}>Session Parameters</span>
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

          <div className="mono" style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 11, color: "var(--text-secondary)" }}>
            <div>Protocol: {protocol.toUpperCase()}</div>
            {clientStatus && (
              <div>
                Native Client:{" "}
                <span style={{ color: clientStatus.installed ? "var(--status-green)" : "var(--status-yellow)" }}>
                  {clientStatus.client_name}
                </span>
              </div>
            )}
            {cfg?.host && <div>Host: {cfg.host}:{port}</div>}
            {protocol === "rdp" && cfg?.username && <div>Username: {cfg.username}</div>}
            {protocol === "rdp" && cfg?.rdpDomain && <div>Domain: {cfg.rdpDomain}</div>}
            {protocol === "rdp" && (
              <div>
                Display: {cfg?.rdpFullscreen ? "Fullscreen" : cfg?.rdpResolution || "Dynamic"}
              </div>
            )}
            {protocol === "vnc" && <div>View-Only: {cfg?.vncViewOnly ? "Yes" : "No"}</div>}
            {protocol === "xdmcp" && (
              <>
                <div>Mode: {(cfg?.xdmcpMode ?? "query").toUpperCase()}</div>
                <div>Local Display: {cfg?.xdmcpDisplay || ":1"} ({cfg?.xdmcpResolution || "1280x800"})</div>
              </>
            )}
          </div>

          {commandPreview && (
            <div
              className="mono"
              style={{
                marginTop: 10,
                padding: "8px 10px",
                borderRadius: 6,
                background: "var(--bg-terminal)",
                border: "1px solid var(--border-subtle)",
                fontSize: 10,
                color: "var(--text-muted)",
                wordBreak: "break-all",
              }}
            >
              {commandPreview}
            </div>
          )}
        </div>
      </div>

      {protocol === "xdmcp" && x11Env && (
        <div className="rdp-panel-card">
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 6 }}>
            <span className={`dot ${x11Env.available ? "green" : "yellow"}`} />
            <span style={{ fontSize: 12, fontWeight: 700 }}>Local X11 Server Status</span>
          </div>
          <div className="mono" style={{ fontSize: 11, color: "var(--text-secondary)" }}>
            {x11Env.provider_hint} {x11Env.display ? `(DISPLAY=${x11Env.display})` : ""}
          </div>
        </div>
      )}
    </div>
  );
}
