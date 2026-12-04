import { useEffect, useState } from "react";
import { Eye, EyeOff, Lock, Save, ShieldAlert, ShieldCheck, X } from "lucide-react";
import type {
  AuthType,
  Folder,
  HostKeyModalState,
  Protocol,
  SessionConfig,
  SftpEntry,
} from "../types/rustterm";

/* --- 1. NEW SESSION MODAL (FR-103, FR-105, FR-301, FR-302) --- */
interface NewSessionModalProps {
  folders: Folder[];
  onClose: () => void;
  onSave: (session: SessionConfig) => void;
}

export function NewSessionModal({ folders, onClose, onSave }: NewSessionModalProps) {
  const [protocol, setProtocol] = useState<Protocol>("ssh");
  const [name, setName] = useState("");
  const [folderId, setFolderId] = useState(folders[0]?.id ?? "f-net");
  const [host, setHost] = useState("10.0.1.10");
  const [port, setPort] = useState("22");
  const [username, setUsername] = useState("netadmin");
  const [jumpHost, setJumpHost] = useState("");
  const [authType, setAuthType] = useState<AuthType>("private_key");
  const [keyPath, setKeyPath] = useState("~/.ssh/id_ed25519");
  const [serialDevice, setSerialDevice] = useState("/dev/tty.usbserial-1420");
  const [baudRate, setBaudRate] = useState("9600");
  const [profile, setProfile] = useState<"cisco" | "linux" | "local">("cisco");

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const finalName = name.trim() || (protocol === "local" ? "Local zsh" : host || "New Session");
    onSave({
      id: `s-${Date.now()}`,
      folderId,
      name: finalName,
      protocol,
      host: protocol === "ssh" || protocol === "telnet" ? host : undefined,
      port: protocol === "ssh" || protocol === "telnet" ? Number(port) || 22 : undefined,
      username: protocol === "ssh" ? username : undefined,
      jumpHost: jumpHost || undefined,
      authType: protocol === "ssh" ? authType : "none",
      keyPath: protocol === "ssh" && authType === "private_key" ? keyPath : undefined,
      serialDevice: protocol === "serial" ? serialDevice : undefined,
      baudRate: protocol === "serial" ? Number(baudRate) || 9600 : undefined,
      profile: protocol === "local" ? "local" : profile,
      syntaxHighlight: true,
      loggingEnabled: true,
    });
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <form className="modal-card wide" onClick={(e) => e.stopPropagation()} onSubmit={handleSubmit}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <div>
            <h2 style={{ fontSize: 17, fontWeight: 700 }}>New Session</h2>
            <p style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 2 }}>
              Choose a protocol and save connection details into your encrypted session tree.
            </p>
          </div>
          <button type="button" className="tab-close" onClick={onClose}>
            <X size={16} />
          </button>
        </div>

        {/* Protocol Tabs */}
        <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 8 }}>
          {(
            [
              ["ssh", "SSHv2"],
              ["local", "Local PTY"],
              ["serial", "Serial RS232"],
              ["telnet", "Telnet"],
            ] as [Protocol, string][]
          ).map(([p, label]) => (
            <button
              type="button"
              key={p}
              className={`btn ${protocol === p ? "btn-primary" : "btn-secondary"}`}
              onClick={() => {
                setProtocol(p);
                if (p === "ssh") setPort("22");
                if (p === "telnet") setPort("23");
              }}
            >
              {label}
            </button>
          ))}
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
          <div className="form-field">
            <label className="form-label">Session Name</label>
            <input
              className="form-input"
              placeholder="e.g. SW-Dist-02"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          <div className="form-field">
            <label className="form-label">Folder</label>
            <select className="form-select" value={folderId} onChange={(e) => setFolderId(e.target.value)}>
              {folders.map((f) => (
                <option key={f.id} value={f.id}>
                  {f.name}
                </option>
              ))}
            </select>
          </div>
        </div>

        {(protocol === "ssh" || protocol === "telnet") && (
          <>
            {protocol === "telnet" && (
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
                Warning: Telnet transmits credentials and traffic in plaintext. Prefer SSHv2 for production devices.
              </div>
            )}
            <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr", gap: 12 }}>
              <div className="form-field">
                <label className="form-label">Remote Host / IP</label>
                <input className="form-input mono" value={host} onChange={(e) => setHost(e.target.value)} required />
              </div>
              <div className="form-field">
                <label className="form-label">Port</label>
                <input className="form-input mono" value={port} onChange={(e) => setPort(e.target.value)} required />
              </div>
            </div>
          </>
        )}

        {protocol === "ssh" && (
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 12 }}>
            <div className="form-field">
              <label className="form-label">Username</label>
              <input className="form-input mono" value={username} onChange={(e) => setUsername(e.target.value)} />
            </div>
            <div className="form-field">
              <label className="form-label">Authentication</label>
              <select className="form-select" value={authType} onChange={(e) => setAuthType(e.target.value as AuthType)}>
                <option value="private_key">Private Key (Ed25519/RSA)</option>
                <option value="password">Password (Vault)</option>
                <option value="agent">SSH Agent</option>
              </select>
            </div>
            <div className="form-field">
              <label className="form-label">Syntax Profile</label>
              <select
                className="form-select"
                value={profile}
                onChange={(e) => setProfile(e.target.value as "cisco" | "linux")}
              >
                <option value="cisco">Cisco IOS / Network</option>
                <option value="linux">Linux / Cloud Server</option>
              </select>
            </div>
          </div>
        )}

        {protocol === "ssh" && authType === "private_key" && (
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
            <div className="form-field">
              <label className="form-label">Private Key Path</label>
              <input className="form-input mono" value={keyPath} onChange={(e) => setKeyPath(e.target.value)} />
            </div>
            <div className="form-field">
              <label className="form-label">SSH Gateway / Jump Host (Optional)</label>
              <select className="form-select mono" value={jumpHost} onChange={(e) => setJumpHost(e.target.value)}>
                <option value="">Direct Connection (No Gateway)</option>
                <option value="bastion-sg (203.0.113.10:2222)">bastion-sg (203.0.113.10:2222)</option>
                <option value="prod-api-01 (172.16.10.5:22)">prod-api-01 (172.16.10.5:22)</option>
              </select>
            </div>
          </div>
        )}

        {protocol === "serial" && (
          <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr", gap: 12 }}>
            <div className="form-field">
              <label className="form-label">Serial Port Device</label>
              <input className="form-input mono" value={serialDevice} onChange={(e) => setSerialDevice(e.target.value)} />
            </div>
            <div className="form-field">
              <label className="form-label">Baud Rate (8N1)</label>
              <select className="form-select mono" value={baudRate} onChange={(e) => setBaudRate(e.target.value)}>
                <option value="9600">9600 (Cisco default)</option>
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
          <button type="submit" className="btn btn-primary">
            Save &amp; Connect
          </button>
        </div>
      </form>
    </div>
  );
}

/* --- 2. VAULT UNLOCK MODAL (FR-104, NFR-002) --- */
interface VaultUnlockModalProps {
  onUnlock: (password: string) => void;
  onLocalOnly: () => void;
}

export function VaultUnlockModal({ onUnlock, onLocalOnly }: VaultUnlockModalProps) {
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
          <h2 style={{ fontSize: 20, fontWeight: 700 }}>Unlock RustTerm Vault</h2>
          <p style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 4, lineHeight: 1.5 }}>
            Enter your Master Password to decrypt saved SSH credentials and private key passphrases.
          </p>
        </div>

        <div className="form-field">
          <label className="form-label">Master Password</label>
          <div className="search-input-wrap" style={{ padding: "8px 12px" }}>
            <input
              type={show ? "text" : "password"}
              className="search-input mono"
              placeholder="Enter master password..."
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
            Unlock Vault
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
              Cancel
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

/* --- 4. QUICK REMOTE TEXT EDITOR MODAL (FR-205) --- */
interface RemoteEditorModalProps {
  file: { entry: SftpEntry; path: string } | null;
  onClose: () => void;
  onSaveUpload: (path: string, filename: string, content: string) => void;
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
              {file.path}/{file.entry.name}
            </h2>
            <p style={{ fontSize: 11, color: "var(--text-secondary)", marginTop: 2 }}>
              Remote Quick Editor · Saving automatically uploads changes over SFTP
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
            onClick={() => onSaveUpload(file.path, file.entry.name, content)}
          >
            <Save size={13} /> Save &amp; Auto-Upload
          </button>
        </div>
      </div>
    </div>
  );
}
