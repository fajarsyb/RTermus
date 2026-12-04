import { useEffect, useState } from "react";
import { Eye, EyeOff, Lock, Save, ShieldAlert, ShieldCheck, X } from "lucide-react";
import { isTauriRuntime, rusttermIpc, type SerialPortInfoDto } from "../lib/ipc";
import type {
  AuthType,
  Folder,
  HostKeyModalState,
  Protocol,
  SessionConfig,
  SftpEntry,
  XdmcpMode,
} from "../types/rustterm";

const DEFAULT_PORTS: Partial<Record<Protocol, number>> = {
  ssh: 22,
  sftp: 22,
  ftp: 21,
  telnet: 23,
  rsh: 514,
  rdp: 3389,
  vnc: 5900,
  xdmcp: 177,
};

const PROTOCOL_OPTIONS: Array<[Protocol, string]> = [
  ["ssh", "SSHv2"],
  ["telnet", "Telnet"],
  ["rsh", "RSH"],
  ["serial", "Serial"],
  ["local", "Local PTY"],
  ["sftp", "SFTP"],
  ["ftp", "FTP"],
  ["rdp", "RDP"],
  ["vnc", "VNC"],
  ["xdmcp", "XDMCP"],
];

/* --- 1. NEW / EDIT SESSION MODAL --- */
interface NewSessionModalProps {
  folders: Folder[];
  savedSessions: SessionConfig[];
  editingSession?: SessionConfig | null;
  onClose: () => void;
  onSave: (session: SessionConfig, connectNow: boolean) => void;
}

export function NewSessionModal({
  folders,
  savedSessions,
  editingSession = null,
  onClose,
  onSave,
}: NewSessionModalProps) {
  const isEditing = !!editingSession;
  const initialProto: Protocol = editingSession?.protocol ?? "ssh";
  const [protocol, setProtocol] = useState<Protocol>(initialProto);
  const [name, setName] = useState(editingSession?.name ?? "");
  const [folderId, setFolderId] = useState<string>(editingSession?.folderId ?? "");
  const [host, setHost] = useState(editingSession?.host ?? "");
  const [port, setPort] = useState(
    String(editingSession?.port ?? DEFAULT_PORTS[initialProto] ?? 22)
  );
  const [username, setUsername] = useState(editingSession?.username ?? "");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [jumpHostId, setJumpHostId] = useState(editingSession?.jumpHostId ?? "");
  const [authType, setAuthType] = useState<AuthType>(
    editingSession?.authType && editingSession.authType !== "none"
      ? editingSession.authType
      : "password"
  );
  const [keyPath, setKeyPath] = useState(editingSession?.keyPath ?? "");
  const [serialDevice, setSerialDevice] = useState(editingSession?.serialDevice ?? "");
  const [serialPorts, setSerialPorts] = useState<SerialPortInfoDto[]>([]);
  const [baudRate, setBaudRate] = useState(String(editingSession?.baudRate ?? 9600));
  const [profile, setProfile] = useState<"cisco" | "linux" | "local">(
    editingSession?.profile ?? "cisco"
  );
  const [legacyCompat, setLegacyCompat] = useState(editingSession?.legacyCompat ?? true);

  // SFTP / FTP / RSH / RDP / VNC / XDMCP options
  const [remotePath, setRemotePath] = useState(editingSession?.remotePath ?? "");
  const [rshLocalUser, setRshLocalUser] = useState(editingSession?.rshLocalUser ?? "");
  const [rshCommand, setRshCommand] = useState(editingSession?.rshCommand ?? "");
  const [rdpDomain, setRdpDomain] = useState(editingSession?.rdpDomain ?? "");
  const [rdpResolution, setRdpResolution] = useState(editingSession?.rdpResolution ?? "dynamic");
  const [rdpFullscreen, setRdpFullscreen] = useState(editingSession?.rdpFullscreen ?? false);
  const [vncViewOnly, setVncViewOnly] = useState(editingSession?.vncViewOnly ?? false);
  const [clipboardSync, setClipboardSync] = useState(editingSession?.clipboardSync ?? true);
  const [xdmcpMode, setXdmcpMode] = useState<XdmcpMode>(editingSession?.xdmcpMode ?? "query");
  const [xdmcpDisplay, setXdmcpDisplay] = useState(editingSession?.xdmcpDisplay ?? ":1");
  const [xdmcpResolution, setXdmcpResolution] = useState(editingSession?.xdmcpResolution ?? "1280x800");

  useEffect(() => {
    if (protocol === "serial" && isTauriRuntime()) {
      rusttermIpc
        .listSerialPorts()
        .then((ports) => {
          setSerialPorts(ports);
          if (ports.length > 0 && !serialDevice) {
            setSerialDevice(ports[0].name);
          }
        })
        .catch(() => {});
    }
  }, [protocol, serialDevice]);

  const sshJumpCandidates = savedSessions.filter(
    (s) => s.protocol === "ssh" && s.id !== editingSession?.id
  );

  const isSshFamily = protocol === "ssh" || protocol === "sftp";
  const needsHostPort =
    protocol === "ssh" ||
    protocol === "sftp" ||
    protocol === "ftp" ||
    protocol === "telnet" ||
    protocol === "rsh" ||
    protocol === "rdp" ||
    protocol === "vnc" ||
    protocol === "xdmcp";
  const hostRequired = needsHostPort && !(protocol === "xdmcp" && xdmcpMode === "broadcast");

  const plaintextWarning: Record<string, string> = {
    telnet: "Warning: Telnet transmits credentials and traffic in plaintext. Prefer SSHv2 for production devices.",
    ftp: "Warning: Standard FTP transmits credentials and files unencrypted. Prefer SFTP when supported by the server.",
    rsh: "Warning: BSD RSH (RFC 1282) uses unencrypted TCP/514 trust authentication without encryption.",
    xdmcp: "Warning: XDMCP (UDP/177) transmits display sessions unencrypted. Use on trusted LANs or over VPN/SSH tunnel.",
  };

  const buildSession = (): SessionConfig => {
    const fallbackName =
      protocol === "local"
        ? "Local Shell"
        : protocol === "xdmcp" && xdmcpMode === "broadcast"
          ? "XDMCP Broadcast"
          : host.trim() || `${protocol.toUpperCase()} Session`;
    const finalName = name.trim() || fallbackName;
    const defaultPort = DEFAULT_PORTS[protocol];
    const resolvedAuth: AuthType = isSshFamily
      ? authType
      : (protocol === "ftp" || protocol === "rdp" || protocol === "vnc") &&
          (password || editingSession?.hasSecret)
        ? "password"
        : "none";

    return {
      id: editingSession?.id ?? `s-${Date.now()}`,
      folderId: folderId || null,
      name: finalName,
      protocol,
      host: needsHostPort && host.trim() ? host.trim() : undefined,
      port: needsHostPort ? Number(port) || defaultPort : undefined,
      username:
        isSshFamily || protocol === "ftp" || protocol === "rsh" || protocol === "rdp"
          ? username.trim() || undefined
          : undefined,
      password:
        ((isSshFamily && authType === "password") ||
          protocol === "ftp" ||
          protocol === "rdp" ||
          protocol === "vnc") &&
        password
          ? password
          : undefined,
      hasSecret: editingSession?.hasSecret,
      jumpHostId: isSshFamily && jumpHostId ? jumpHostId : null,
      authType: resolvedAuth,
      keyPath: isSshFamily && authType === "private_key" ? keyPath.trim() : undefined,
      legacyCompat: isSshFamily ? legacyCompat : false,
      serialDevice: protocol === "serial" ? serialDevice.trim() : undefined,
      baudRate: protocol === "serial" ? Number(baudRate) || 9600 : undefined,
      remotePath: protocol === "sftp" || protocol === "ftp" ? remotePath.trim() || undefined : undefined,
      rshLocalUser: protocol === "rsh" ? rshLocalUser.trim() || undefined : undefined,
      rshCommand: protocol === "rsh" ? rshCommand.trim() || undefined : undefined,
      rdpDomain: protocol === "rdp" ? rdpDomain.trim() || undefined : undefined,
      rdpResolution: protocol === "rdp" ? rdpResolution : undefined,
      rdpFullscreen: protocol === "rdp" ? rdpFullscreen : undefined,
      vncViewOnly: protocol === "vnc" ? vncViewOnly : undefined,
      clipboardSync: protocol === "rdp" || protocol === "vnc" ? clipboardSync : undefined,
      xdmcpMode: protocol === "xdmcp" ? xdmcpMode : undefined,
      xdmcpDisplay: protocol === "xdmcp" ? xdmcpDisplay.trim() || ":1" : undefined,
      xdmcpResolution: protocol === "xdmcp" ? xdmcpResolution : undefined,
      profile: protocol === "local" ? "local" : profile,
      syntaxHighlight: editingSession?.syntaxHighlight ?? true,
      loggingEnabled: editingSession?.loggingEnabled ?? true,
    };
  };

  const handleSubmit = (e: React.FormEvent, connectNow = true) => {
    e.preventDefault();
    if (hostRequired && !host.trim()) return;
    onSave(buildSession(), connectNow);
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <form
        className="modal-card wide"
        style={{ maxHeight: "90vh", overflowY: "auto" }}
        onClick={(e) => e.stopPropagation()}
        onSubmit={(e) => handleSubmit(e, !isEditing)}
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <div>
            <h2 style={{ fontSize: 17, fontWeight: 700 }}>
              {isEditing ? "Edit Session" : "New Session"}
            </h2>
            <p style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 2 }}>
              {isEditing
                ? "Update host configuration or assign to a different group."
                : "Configure connection parameters and save into your local SQLite session store."}
            </p>
          </div>
          <button type="button" className="tab-close" onClick={onClose}>
            <X size={16} />
          </button>
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "repeat(5, 1fr)", gap: 6 }}>
          {PROTOCOL_OPTIONS.map(([p, label]) => (
            <button
              type="button"
              key={p}
              className={`btn ${protocol === p ? "btn-primary" : "btn-secondary"}`}
              style={{ padding: "7px 8px", fontSize: 11 }}
              onClick={() => {
                setProtocol(p);
                const defPort = DEFAULT_PORTS[p];
                if (defPort) setPort(String(defPort));
              }}
            >
              {label}
            </button>
          ))}
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
          <div className="form-field">
            <label className="form-label">Session Name</label>
            <input className="form-input" value={name} onChange={(e) => setName(e.target.value)} />
          </div>
          <div className="form-field">
            <label className="form-label">Group</label>
            <select className="form-select" value={folderId} onChange={(e) => setFolderId(e.target.value)}>
              <option value="">Ungrouped</option>
              {folders.map((f) => (
                <option key={f.id} value={f.id}>
                  {f.name}
                </option>
              ))}
            </select>
          </div>
        </div>

        {plaintextWarning[protocol] && (
          <div
            style={{
              padding: "8px 12px",
              borderRadius: 6,
              background: "var(--status-yellow-soft)",
              border: "1px solid var(--status-yellow)",
              color: "var(--status-yellow)",
              fontSize: 11,
            }}
          >
            {plaintextWarning[protocol]}
          </div>
        )}

        {needsHostPort && (
          <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr", gap: 12 }}>
            <div className="form-field">
              <label className="form-label">
                Remote Host / IP{!hostRequired ? " (Optional for Broadcast)" : ""}
              </label>
              <input
                className="form-input mono"
                value={host}
                onChange={(e) => setHost(e.target.value)}
                required={hostRequired}
              />
            </div>
            <div className="form-field">
              <label className="form-label">Port</label>
              <input className="form-input mono" value={port} onChange={(e) => setPort(e.target.value)} required />
            </div>
          </div>
        )}

        {isSshFamily && (
          <>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 12 }}>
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
                <label className="form-label">Authentication</label>
                <select className="form-select" value={authType} onChange={(e) => setAuthType(e.target.value as AuthType)}>
                  <option value="password">Password</option>
                  <option value="private_key">Private Key (Ed25519/RSA)</option>
                  <option value="agent">SSH Agent</option>
                </select>
              </div>
              {protocol === "ssh" ? (
                <div className="form-field">
                  <label className="form-label">Device Profile</label>
                  <select
                    className="form-select"
                    value={profile}
                    onChange={(e) => {
                      const next = e.target.value as "cisco" | "linux";
                      setProfile(next);
                      setLegacyCompat(next === "cisco");
                    }}
                  >
                    <option value="cisco">Network Switch / Router</option>
                    <option value="linux">Linux / Cloud Server</option>
                  </select>
                </div>
              ) : (
                <div className="form-field">
                  <label className="form-label">Initial Remote Path</label>
                  <input
                    className="form-input mono"
                    value={remotePath}
                    onChange={(e) => setRemotePath(e.target.value)}
                  />
                </div>
              )}
            </div>

            {authType === "password" && (
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
                <div className="form-field">
                  <label className="form-label">
                    Password{isEditing && editingSession?.hasSecret ? " (leave blank to keep saved)" : ""}
                  </label>
                  <div className="search-input-wrap" style={{ padding: "6px 10px" }}>
                    <input
                      type={showPassword ? "text" : "password"}
                      className="search-input mono"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      required={!isEditing}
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
                <div className="form-field">
                  <label className="form-label">SSH Gateway / Jump Host (Optional)</label>
                  <select className="form-select mono" value={jumpHostId} onChange={(e) => setJumpHostId(e.target.value)}>
                    <option value="">Direct Connection (No Gateway)</option>
                    {sshJumpCandidates.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.name} ({s.host}:{s.port ?? 22})
                      </option>
                    ))}
                  </select>
                </div>
              </div>
            )}

            {authType === "private_key" && (
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
                <div className="form-field">
                  <label className="form-label">Private Key Path</label>
                  <input className="form-input mono" value={keyPath} onChange={(e) => setKeyPath(e.target.value)} />
                </div>
                <div className="form-field">
                  <label className="form-label">SSH Gateway / Jump Host (Optional)</label>
                  <select className="form-select mono" value={jumpHostId} onChange={(e) => setJumpHostId(e.target.value)}>
                    <option value="">Direct Connection (No Gateway)</option>
                    {sshJumpCandidates.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.name} ({s.host}:{s.port ?? 22})
                      </option>
                    ))}
                  </select>
                </div>
              </div>
            )}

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
                checked={legacyCompat}
                onChange={(e) => setLegacyCompat(e.target.checked)}
                style={{ accentColor: "#f97316" }}
              />
              <span>Legacy Compatibility Mode (DH-SHA1 &amp; ssh-rsa)</span>
            </label>
          </>
        )}

        {protocol === "ftp" && (
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 12 }}>
            <div className="form-field">
              <label className="form-label">Username (blank = anonymous)</label>
              <input
                className="form-input mono"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
              />
            </div>
            <div className="form-field">
              <label className="form-label">
                Password{isEditing && editingSession?.hasSecret ? " (leave blank to keep)" : ""}
              </label>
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
            <div className="form-field">
              <label className="form-label">Initial Remote Path</label>
              <input
                className="form-input mono"
                value={remotePath}
                onChange={(e) => setRemotePath(e.target.value)}
              />
            </div>
          </div>
        )}

        {protocol === "rsh" && (
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 12 }}>
            <div className="form-field">
              <label className="form-label">Remote Username</label>
              <input
                className="form-input mono"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
              />
            </div>
            <div className="form-field">
              <label className="form-label">Local Username (Optional)</label>
              <input
                className="form-input mono"
                value={rshLocalUser}
                onChange={(e) => setRshLocalUser(e.target.value)}
              />
            </div>
            <div className="form-field">
              <label className="form-label">Command (blank = prompt)</label>
              <input
                className="form-input mono"
                value={rshCommand}
                onChange={(e) => setRshCommand(e.target.value)}
              />
            </div>
          </div>
        )}

        {protocol === "rdp" && (
          <>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 12 }}>
              <div className="form-field">
                <label className="form-label">Username</label>
                <input
                  className="form-input mono"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                />
              </div>
              <div className="form-field">
                <label className="form-label">Domain (Optional)</label>
                <input
                  className="form-input mono"
                  value={rdpDomain}
                  onChange={(e) => setRdpDomain(e.target.value)}
                />
              </div>
              <div className="form-field">
                <label className="form-label">
                  Password{isEditing && editingSession?.hasSecret ? " (leave blank to keep)" : " (Vault Encrypted)"}
                </label>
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
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 2fr", gap: 12, alignItems: "end" }}>
              <div className="form-field">
                <label className="form-label">Display Resolution</label>
                <select
                  className="form-select mono"
                  value={rdpResolution}
                  onChange={(e) => setRdpResolution(e.target.value)}
                >
                  <option value="dynamic">Auto-Fit Tab Size</option>
                  <option value="1280x720">1280x720 (HD)</option>
                  <option value="1280x800">1280x800</option>
                  <option value="1440x900">1440x900</option>
                  <option value="1920x1080">1920x1080 (Full HD)</option>
                  <option value="2560x1440">2560x1440 (QHD)</option>
                </select>
              </div>
              <div style={{ display: "flex", flexDirection: "column", gap: 6, paddingBottom: 4 }}>
                <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12, color: "var(--text-secondary)", cursor: "pointer" }}>
                  <input
                    type="checkbox"
                    checked={clipboardSync}
                    onChange={(e) => setClipboardSync(e.target.checked)}
                    style={{ accentColor: "#f97316" }}
                  />
                  <span>Auto-Sync Clipboard (Local &amp; Across Open Remotes)</span>
                </label>
                <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12, color: "var(--text-secondary)", cursor: "pointer" }}>
                  <input
                    type="checkbox"
                    checked={rdpFullscreen}
                    onChange={(e) => setRdpFullscreen(e.target.checked)}
                    style={{ accentColor: "#f97316" }}
                  />
                  <span>Launch External Client in Fullscreen</span>
                </label>
              </div>
            </div>
          </>
        )}

        {protocol === "vnc" && (
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12, alignItems: "end" }}>
            <div className="form-field">
              <label className="form-label">
                VNC Password{isEditing && editingSession?.hasSecret ? " (leave blank to keep)" : " (Optional)"}
              </label>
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
            <div style={{ display: "flex", flexDirection: "column", gap: 6, paddingBottom: 4 }}>
              <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12, color: "var(--text-secondary)", cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={clipboardSync}
                  onChange={(e) => setClipboardSync(e.target.checked)}
                  style={{ accentColor: "#f97316" }}
                />
                <span>Auto-Sync Clipboard (Local &amp; Across Open Remotes)</span>
              </label>
              <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12, color: "var(--text-secondary)", cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={vncViewOnly}
                  onChange={(e) => setVncViewOnly(e.target.checked)}
                  style={{ accentColor: "#f97316" }}
                />
                <span>View-Only Mode (disable remote input)</span>
              </label>
            </div>
          </div>
        )}

        {protocol === "xdmcp" && (
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 12 }}>
            <div className="form-field">
              <label className="form-label">XDMCP Mode</label>
              <select
                className="form-select"
                value={xdmcpMode}
                onChange={(e) => setXdmcpMode(e.target.value as XdmcpMode)}
              >
                <option value="query">Direct Query (-query)</option>
                <option value="indirect">Indirect Query (-indirect)</option>
                <option value="broadcast">LAN Broadcast (-broadcast)</option>
              </select>
            </div>
            <div className="form-field">
              <label className="form-label">Local X Display</label>
              <input
                className="form-input mono"
                value={xdmcpDisplay}
                onChange={(e) => setXdmcpDisplay(e.target.value)}
              />
            </div>
            <div className="form-field">
              <label className="form-label">Screen Size</label>
              <select
                className="form-select mono"
                value={xdmcpResolution}
                onChange={(e) => setXdmcpResolution(e.target.value)}
              >
                <option value="1280x800">1280x800</option>
                <option value="1440x900">1440x900</option>
                <option value="1920x1080">1920x1080</option>
              </select>
            </div>
          </div>
        )}

        {protocol === "serial" && (
          <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr", gap: 12 }}>
            <div className="form-field">
              <label className="form-label">Serial Port Device</label>
              {serialPorts.length > 0 ? (
                <select className="form-select mono" value={serialDevice} onChange={(e) => setSerialDevice(e.target.value)}>
                  {serialPorts.map((p) => (
                    <option key={p.name} value={p.name}>
                      {p.name} ({p.description})
                    </option>
                  ))}
                </select>
              ) : (
                <input
                  className="form-input mono"
                  value={serialDevice}
                  onChange={(e) => setSerialDevice(e.target.value)}
                  required
                />
              )}
            </div>
            <div className="form-field">
              <label className="form-label">Baud Rate (8N1)</label>
              <select className="form-select mono" value={baudRate} onChange={(e) => setBaudRate(e.target.value)}>
                <option value="9600">9600 (Console default)</option>
                <option value="38400">38400</option>
                <option value="115200">115200</option>
              </select>
            </div>
          </div>
        )}

        <div style={{ display: "flex", justifyContent: "flex-end", gap: 10, marginTop: 4 }}>
          <button type="button" className="btn btn-secondary" onClick={onClose}>
            Cancel
          </button>
          <button type="button" className="btn btn-secondary" onClick={(e) => handleSubmit(e, false)}>
            {isEditing ? "Save Changes" : "Save Only"}
          </button>
          <button type="button" className="btn btn-primary" onClick={(e) => handleSubmit(e, true)}>
            Save &amp; Connect
          </button>
        </div>
      </form>
    </div>
  );
}

/* --- 2. VAULT UNLOCK MODAL (FR-104, NFR-002) --- */
interface VaultUnlockModalProps {
  initialized: boolean;
  onUnlock: (password: string) => void;
  onLocalOnly: () => void;
}

export function VaultUnlockModal({ initialized, onUnlock, onLocalOnly }: VaultUnlockModalProps) {
  const [pw, setPw] = useState("");
  const [show, setShow] = useState(false);

  return (
    <div className="modal-backdrop">
      <form
        className="modal-card"
        onSubmit={(e) => {
          e.preventDefault();
          onUnlock(pw);
        }}
      >
        <div style={{ display: "inline-flex", alignItems: "center", gap: 6, padding: "4px 10px", borderRadius: 6, background: "var(--bg-elevated)", width: "fit-content" }}>
          <Lock size={12} color="#f97316" />
          <span className="mono" style={{ fontSize: 11, color: "var(--accent-rust)", fontWeight: 600 }}>
            AES-256-GCM · Argon2id
          </span>
        </div>

        <div>
          <h2 style={{ fontSize: 20, fontWeight: 700 }}>
            {initialized ? "Unlock RustTerm Vault" : "Initialize RustTerm Vault"}
          </h2>
          <p style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 4, lineHeight: 1.5 }}>
            {initialized
              ? "Enter your Master Password to decrypt saved session credentials and private key passphrases."
              : "Create a Master Password (min 8 characters) to encrypt saved session passwords and keys locally."}
          </p>
        </div>

        <div className="form-field">
          <label className="form-label">Master Password</label>
          <div className="search-input-wrap" style={{ padding: "8px 12px" }}>
            <input
              type={show ? "text" : "password"}
              className="search-input mono"
              value={pw}
              onChange={(e) => setPw(e.target.value)}
              autoFocus
            />
            <button type="button" onClick={() => setShow((s) => !s)} style={{ color: "var(--text-muted)" }}>
              {show ? <EyeOff size={14} /> : <Eye size={14} />}
            </button>
          </div>
        </div>

        <div style={{ padding: "9px 12px", borderRadius: 6, background: "var(--bg-elevated)", fontSize: 11, color: "var(--text-secondary)" }}>
          Zero plaintext secrets on disk · Automatically locks after 15 minutes idle
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <button type="submit" className="btn btn-primary" style={{ width: "100%" }}>
            {initialized ? "Unlock Vault" : "Create & Unlock Vault"}
          </button>
          <button type="button" className="btn btn-secondary" style={{ width: "100%" }} onClick={onLocalOnly}>
            Continue in Local-Only Mode
          </button>
        </div>
      </form>
    </div>
  );
}

/* --- 3. HOST KEY VERIFICATION MODAL (FR-106: TOFU & MITM) --- */
interface HostKeyModalProps {
  state: HostKeyModalState;
  onTrust: () => void;
  onClose: () => void;
}

export function HostKeyModal({ state, onTrust, onClose }: HostKeyModalProps) {
  if (!state) return null;

  if (state.kind === "tofu") {
    return (
      <div className="modal-backdrop" onClick={onClose}>
        <div className="modal-card info" onClick={(e) => e.stopPropagation()}>
          <div style={{ display: "inline-flex", alignItems: "center", gap: 6, padding: "4px 10px", borderRadius: 6, background: "var(--bg-elevated)", width: "fit-content" }}>
            <ShieldCheck size={13} color="#38bdf8" />
            <span className="mono" style={{ fontSize: 11, color: "var(--status-cyan)", fontWeight: 700 }}>
              FIRST CONNECTION · TOFU
            </span>
          </div>

          <div>
            <h2 style={{ fontSize: 18, fontWeight: 700 }}>Verify Unknown Host Key</h2>
            <p style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 4, lineHeight: 1.5 }}>
              The authenticity of host <strong className="mono">{state.hostPort}</strong> cannot be established. Confirm the SHA-256 fingerprint before trusting.
            </p>
          </div>

          <div style={{ padding: "10px 12px", borderRadius: 8, background: "var(--bg-terminal)", border: "1px solid var(--border-subtle)" }}>
            <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)", marginBottom: 4 }}>
              Host: {state.hostPort} · Key: {state.keyType}
            </div>
            <div className="mono" style={{ fontSize: 11, color: "var(--status-cyan)", fontWeight: 700, wordBreak: "break-all" }}>
              {state.fingerprint}
            </div>
          </div>

          <div style={{ display: "flex", gap: 10 }}>
            <button className="btn btn-secondary" style={{ flex: 1 }} onClick={onClose}>
              Reject
            </button>
            <button className="btn btn-primary" style={{ flex: 1 }} onClick={onTrust}>
              Trust &amp; Connect
            </button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card danger" onClick={(e) => e.stopPropagation()}>
        <div style={{ display: "inline-flex", alignItems: "center", gap: 6, padding: "4px 10px", borderRadius: 6, background: "var(--status-red)", width: "fit-content" }}>
          <ShieldAlert size={13} color="#ffffff" />
          <span className="mono" style={{ fontSize: 11, color: "#ffffff", fontWeight: 700 }}>
            SECURITY ALERT · POSSIBLE MITM
          </span>
        </div>

        <div>
          <h2 style={{ fontSize: 18, fontWeight: 700 }}>Host Key Mismatch Blocked</h2>
          <p style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 4, lineHeight: 1.5 }}>
            The remote host key for <strong className="mono">{state.hostPort}</strong> has changed since your last connection. Connection aborted automatically for your safety.
          </p>
        </div>

        <div style={{ padding: "10px 12px", borderRadius: 8, background: "var(--bg-terminal)", border: "1px solid rgba(239,68,68,0.5)", display: "flex", flexDirection: "column", gap: 5 }}>
          <div className="mono" style={{ fontSize: 11, color: "var(--status-green)", wordBreak: "break-all" }}>
            Expected: {state.expected}
          </div>
          <div className="mono" style={{ fontSize: 11, color: "var(--status-red)", fontWeight: 700, wordBreak: "break-all" }}>
            Received: {state.actual}
          </div>
        </div>

        <button className="btn btn-danger" style={{ width: "100%" }} onClick={onClose}>
          Close Connection
        </button>
      </div>
    </div>
  );
}

/* --- 4. QUICK REMOTE TEXT EDITOR MODAL (SFTP & FTP) --- */
interface RemoteEditorModalProps {
  file: { entry: SftpEntry; path: string; protocol: "sftp" | "ftp"; tabId: string } | null;
  onClose: () => void;
  onSaveUpload: (path: string, filename: string, content: string, protocol: "sftp" | "ftp", tabId: string) => void;
}

export function RemoteEditorModal({ file, onClose, onSaveUpload }: RemoteEditorModalProps) {
  const [content, setContent] = useState(file?.entry.content ?? "");

  useEffect(() => {
    setContent(file?.entry.content ?? "");
  }, [file]);

  if (!file) return null;

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card wide" onClick={(e) => e.stopPropagation()}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <div>
            <h2 className="mono" style={{ fontSize: 15, fontWeight: 700 }}>
              {file.path === "/" ? "" : file.path}/{file.entry.name}
            </h2>
            <p style={{ fontSize: 11, color: "var(--text-secondary)", marginTop: 2 }}>
              Remote Quick Editor · Saving automatically uploads changes over {file.protocol.toUpperCase()}
            </p>
          </div>
          <button className="tab-close" onClick={onClose}>
            <X size={16} />
          </button>
        </div>

        <textarea
          className="form-textarea mono"
          rows={14}
          value={content}
          onChange={(e) => setContent(e.target.value)}
          style={{ lineHeight: 1.5, resize: "vertical" }}
        />

        <div style={{ display: "flex", justifyContent: "flex-end", gap: 10 }}>
          <button className="btn btn-secondary" onClick={onClose}>
            Cancel
          </button>
          <button
            className="btn btn-primary"
            onClick={() => onSaveUpload(file.path, file.entry.name, content, file.protocol, file.tabId)}
          >
            <Save size={13} /> Save &amp; Auto-Upload
          </button>
        </div>
      </div>
    </div>
  );
}
