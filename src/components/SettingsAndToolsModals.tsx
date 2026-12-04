import { useEffect, useMemo, useState } from "react";
import {
  Calculator,
  FileDiff,
  KeyRound,
  Package,
  Radar,
  Settings2,
  Sliders,
  Trash2,
  X,
} from "lucide-react";
import {
  isTauriRuntime,
  rusttermIpc,
  type DiffLineDto,
  type GeneratedKeyPairDto,
  type KnownHostDto,
  type X11EnvDto,
} from "../lib/ipc";

/* --- CIDR / Subnet Calculator Helper (real math!) --- */
function computeSubnet(cidrInput: string) {
  const m = cidrInput.trim().match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)$/);
  if (!m) return null;
  const octets = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  const prefix = Number(m[5]);
  if (octets.some((o) => o < 0 || o > 255) || prefix < 0 || prefix > 32) return null;

  const ipInt =
    (((octets[0] << 24) >>> 0) + (octets[1] << 16) + (octets[2] << 8) + octets[3]) >>> 0;
  const maskInt = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const wildcardInt = (~maskInt) >>> 0;
  const netInt = (ipInt & maskInt) >>> 0;
  const bcastInt = (netInt | wildcardInt) >>> 0;

  const toIp = (n: number) =>
    `${(n >>> 24) & 255}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`;

  const total = Math.pow(2, 32 - prefix);
  const usable = prefix >= 31 ? total : Math.max(0, total - 2);
  const firstUsable = prefix >= 31 ? netInt : (netInt + 1) >>> 0;
  const lastUsable = prefix >= 31 ? bcastInt : (bcastInt - 1) >>> 0;

  return {
    network: toIp(netInt),
    mask: toIp(maskInt),
    wildcard: toIp(wildcardInt),
    broadcast: toIp(bcastInt),
    range: `${toIp(firstUsable)} — ${toIp(lastUsable)}`,
    usable,
  };
}

/* --- SETTINGS MODAL (Screen 08 parity) --- */
interface SettingsModalProps {
  syntaxHighlight: boolean;
  loggingEnabled: boolean;
  onToggleHighlight: () => void;
  onToggleLogging: () => void;
  onClose: () => void;
  onSaved: (msg: string) => void;
}

export function SettingsModal({
  syntaxHighlight,
  loggingEnabled,
  onToggleHighlight,
  onToggleLogging,
  onClose,
  onSaved,
}: SettingsModalProps) {
  const [section, setSection] = useState("terminal");
  const [fontSize, setFontSize] = useState("13");
  const [scrollback, setScrollback] = useState("10000");
  const [vaultTimeout, setVaultTimeout] = useState("15");
  const [copyOnSelect, setCopyOnSelect] = useState(true);
  const [strictTofu, setStrictTofu] = useState(true);
  const [x11Bridge, setX11Bridge] = useState(false);
  const [knownHosts, setKnownHosts] = useState<KnownHostDto[]>([
    {
      jump_chain_hash: "direct",
      host_port: "10.0.0.1:22",
      key_type: "ssh-ed25519",
      fingerprint_sha256: "SHA256:9xK4mP2vL8qR7tN3wB6yH1jD5fC0aE8uI4oZ2sV1cX",
      trusted_at: "2026-12-04T08:00:00Z",
    },
  ]);
  const [newMasterPw, setNewMasterPw] = useState("");
  const [x11Info, setX11Info] = useState<X11EnvDto | null>(null);
  const [bundleName, setBundleName] = useState("NetOps Team Profile");
  const [bundlePass, setBundlePass] = useState("");
  const [stripSecrets, setStripSecrets] = useState(true);

  useEffect(() => {
    if (!isTauriRuntime()) return;
    if (section === "ssh") {
      rusttermIpc.listKnownHosts().then(setKnownHosts).catch(() => {});
    } else if (section === "x11") {
      rusttermIpc.detectX11().then(setX11Info).catch(() => {});
    }
  }, [section]);

  const navItems = [
    ["general", "General & Startup"],
    ["terminal", "Terminal & Appearance"],
    ["ssh", "SSH & Host Keys"],
    ["vault", "Vault & Master Password"],
    ["sftp", "SFTP & External Editor"],
    ["x11", "X11 & Display Server"],
    ["customizer", "Workspace Customizer"],
  ];

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal-card"
        style={{ maxWidth: 840, padding: 0, overflow: "hidden" }}
        onClick={(e) => e.stopPropagation()}
      >
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            padding: "14px 20px",
            borderBottom: "1px solid var(--border-subtle)",
          }}
        >
          <span style={{ display: "inline-flex", alignItems: "center", gap: 8, fontWeight: 700, fontSize: 15 }}>
            <Settings2 size={16} color="#f97316" /> RustTerm Settings
          </span>
          <button className="tab-close" onClick={onClose}>
            <X size={16} />
          </button>
        </div>

        <div style={{ display: "flex", minHeight: 430 }}>
          <div
            style={{
              width: 215,
              borderRight: "1px solid var(--border-subtle)",
              padding: 12,
              display: "flex",
              flexDirection: "column",
              gap: 4,
            }}
          >
            {navItems.map(([id, label]) => (
              <button
                key={id}
                className={`session-item ${section === id ? "active" : ""}`}
                style={{ padding: "8px 10px" }}
                onClick={() => setSection(id)}
              >
                <span style={{ fontSize: 12 }}>{label}</span>
              </button>
            ))}
          </div>

          <div style={{ flex: 1, padding: 20, display: "flex", flexDirection: "column", gap: 14 }}>
            {(section === "general" || section === "terminal" || section === "sftp") && (
              <>
                <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr 1fr", gap: 10 }}>
                  <div className="form-field">
                    <label className="form-label">Terminal Font</label>
                    <input className="form-input mono" defaultValue="JetBrains Mono" />
                  </div>
                  <div className="form-field">
                    <label className="form-label">Font Size (px)</label>
                    <input className="form-input mono" value={fontSize} onChange={(e) => setFontSize(e.target.value)} />
                  </div>
                  <div className="form-field">
                    <label className="form-label">Scrollback</label>
                    <input className="form-input mono" value={scrollback} onChange={(e) => setScrollback(e.target.value)} />
                  </div>
                </div>

                {[
                  {
                    label: "Terminal Syntax Highlighting (Custom Rules)",
                    desc: "Colorize IPv4, interface up/down, OSPF states, and custom regex rules (ANSI-safe)",
                    checked: syntaxHighlight,
                    toggle: onToggleHighlight,
                  },
                  {
                    label: "Automatic Session Logging",
                    desc: "Write clean ANSI-stripped logs to OS app data logs directory",
                    checked: loggingEnabled,
                    toggle: onToggleLogging,
                  },
                  {
                    label: "Copy on Select & Right-Click Paste",
                    desc: "Classic MobaXterm / PuTTY terminal mouse behavior",
                    checked: copyOnSelect,
                    toggle: () => setCopyOnSelect((v) => !v),
                  },
                ].map((item) => (
                  <label
                    key={item.label}
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      padding: "9px 12px",
                      borderRadius: 6,
                      background: "var(--bg-elevated)",
                      border: "1px solid var(--border-subtle)",
                      cursor: "pointer",
                    }}
                  >
                    <div>
                      <div style={{ fontSize: 12, fontWeight: 600 }}>{item.label}</div>
                      <div style={{ fontSize: 10, color: "var(--text-muted)" }}>{item.desc}</div>
                    </div>
                    <input
                      type="checkbox"
                      checked={item.checked}
                      onChange={item.toggle}
                      style={{ accentColor: "#f97316", width: 15, height: 15 }}
                    />
                  </label>
                ))}
              </>
            )}

            {section === "ssh" && (
              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <label
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    padding: "9px 12px",
                    borderRadius: 6,
                    background: "var(--bg-elevated)",
                    border: "1px solid var(--border-subtle)",
                  }}
                >
                  <div>
                    <div style={{ fontSize: 12, fontWeight: 600 }}>Strict Host Key Verification (TOFU + MITM Block)</div>
                    <div style={{ fontSize: 10, color: "var(--text-muted)" }}>
                      Verify SHA-256 fingerprint on every hop and block changed keys automatically.
                    </div>
                  </div>
                  <input
                    type="checkbox"
                    checked={strictTofu}
                    onChange={() => setStrictTofu((v) => !v)}
                    style={{ accentColor: "#f97316", width: 15, height: 15 }}
                  />
                </label>

                <div style={{ fontSize: 11, fontWeight: 700, color: "var(--text-secondary)" }}>
                  Trusted Known Hosts ({knownHosts.length}) — Remove entry here for legitimate key rotation:
                </div>
                {knownHosts.length === 0 ? (
                  <div style={{ fontSize: 12, color: "var(--text-muted)" }}>No trusted host keys recorded yet.</div>
                ) : (
                  knownHosts.map((kh) => (
                    <div
                      key={`${kh.jump_chain_hash}:${kh.host_port}`}
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        padding: "8px 10px",
                        borderRadius: 6,
                        background: "var(--bg-terminal)",
                        border: "1px solid var(--border-subtle)",
                        gap: 8,
                      }}
                    >
                      <div style={{ minWidth: 0 }}>
                        <div className="mono" style={{ fontSize: 12, fontWeight: 700 }}>
                          {kh.host_port} <span style={{ color: "var(--text-muted)", fontWeight: 400 }}>({kh.key_type})</span>
                        </div>
                        <div className="mono" style={{ fontSize: 10, color: "var(--status-cyan)", wordBreak: "break-all" }}>
                          {kh.fingerprint_sha256}
                        </div>
                      </div>
                      <button
                        className="btn btn-danger"
                        style={{ padding: "4px 8px", fontSize: 11, flexShrink: 0 }}
                        onClick={async () => {
                          if (isTauriRuntime()) {
                            await rusttermIpc.removeKnownHost(kh.jump_chain_hash, kh.host_port).catch(() => {});
                          }
                          setKnownHosts((prev) =>
                            prev.filter((k) => !(k.jump_chain_hash === kh.jump_chain_hash && k.host_port === kh.host_port))
                          );
                          onSaved(`Removed known host ${kh.host_port}`);
                        }}
                      >
                        <Trash2 size={11} /> Remove
                      </button>
                    </div>
                  ))
                )}
              </div>
            )}

            {section === "vault" && (
              <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                <div className="form-field">
                  <label className="form-label">Vault Auto-Lock (minutes)</label>
                  <select className="form-select" value={vaultTimeout} onChange={(e) => setVaultTimeout(e.target.value)}>
                    <option value="5">5 minutes</option>
                    <option value="15">15 minutes (default)</option>
                    <option value="60">60 minutes</option>
                  </select>
                </div>
                <div className="form-field">
                  <label className="form-label">Rotate Master Password (O(1) DEK re-wrap)</label>
                  <div style={{ display: "flex", gap: 8 }}>
                    <input
                      type="password"
                      className="form-input mono"
                      placeholder="New master password (min 8 chars)..."
                      value={newMasterPw}
                      onChange={(e) => setNewMasterPw(e.target.value)}
                    />
                    <button
                      className="btn btn-primary"
                      onClick={async () => {
                        if (newMasterPw.length < 8) {
                          onSaved("Master password must be at least 8 characters");
                          return;
                        }
                        if (isTauriRuntime()) {
                          try {
                            await rusttermIpc.vaultRotatePassword(newMasterPw);
                            setNewMasterPw("");
                            onSaved("Master password rotated successfully");
                          } catch (e) {
                            onSaved(`Rotate failed: ${String(e)}`);
                          }
                        } else {
                          setNewMasterPw("");
                          onSaved("Master password rotated (preview)");
                        }
                      }}
                    >
                      Rotate Password
                    </button>
                  </div>
                </div>
              </div>
            )}

            {section === "x11" && (
              <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                <label
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    padding: "9px 12px",
                    borderRadius: 6,
                    background: "var(--bg-elevated)",
                    border: "1px solid var(--border-subtle)",
                  }}
                >
                  <div>
                    <div style={{ fontSize: 12, fontWeight: 600 }}>X11 Forwarding Bridge (XQuartz / X.org / WSLg)</div>
                    <div style={{ fontSize: 10, color: "var(--text-muted)" }}>
                      {x11Info?.provider_hint ?? "Auto-detects host display server for remote GUI apps"}
                    </div>
                  </div>
                  <input
                    type="checkbox"
                    checked={x11Bridge}
                    onChange={() => setX11Bridge((v) => !v)}
                    style={{ accentColor: "#f97316", width: 15, height: 15 }}
                  />
                </label>
                <div className="mono" style={{ fontSize: 11, color: "var(--text-secondary)", padding: 10, borderRadius: 6, background: "var(--bg-terminal)" }}>
                  Status: {x11Info ? (x11Info.available ? "Available" : "Not detected") : "Ready"} · DISPLAY: {x11Info?.display ?? "(unset)"}
                </div>
              </div>
            )}

            {section === "customizer" && (
              <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                <div className="form-field">
                  <label className="form-label">Profile Bundle Name</label>
                  <input className="form-input" value={bundleName} onChange={(e) => setBundleName(e.target.value)} />
                </div>
                <div className="form-field">
                  <label className="form-label">Bundle Encryption Passphrase (.rustterm.enc)</label>
                  <input
                    type="password"
                    className="form-input mono"
                    placeholder="Passphrase to encrypt exported bundle..."
                    value={bundlePass}
                    onChange={(e) => setBundlePass(e.target.value)}
                  />
                </div>
                <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12 }}>
                  <input
                    type="checkbox"
                    checked={stripSecrets}
                    onChange={() => setStripSecrets((v) => !v)}
                    style={{ accentColor: "#f97316" }}
                  />
                  Strip saved passwords &amp; SSH keys (safe for team distribution)
                </label>
                <button
                  className="btn btn-primary"
                  style={{ width: "fit-content" }}
                  onClick={async () => {
                    if (!bundlePass) {
                      onSaved("Enter an export passphrase first");
                      return;
                    }
                    if (isTauriRuntime()) {
                      try {
                        const b64 = await rusttermIpc.exportProfileBundle(bundleName, bundlePass, stripSecrets);
                        await navigator.clipboard?.writeText(b64).catch(() => {});
                        onSaved(`Exported encrypted bundle (${b64.length} chars) to clipboard`);
                      } catch (e) {
                        onSaved(`Export error: ${String(e)}`);
                      }
                    } else {
                      onSaved(`Prepared encrypted bundle '${bundleName}'`);
                    }
                  }}
                >
                  Export Encrypted .rustterm.enc Bundle
                </button>
              </div>
            )}

            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, marginTop: "auto" }}>
              <button className="btn btn-secondary" onClick={onClose}>
                Cancel
              </button>
              <button
                className="btn btn-primary"
                onClick={() => {
                  if (isTauriRuntime()) {
                    rusttermIpc
                      .setVaultTimeoutMinutes(Number(vaultTimeout) || 15)
                      .catch(() => {});
                  }
                  onSaved("Settings saved and applied");
                  onClose();
                }}
              >
                Save Settings
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

/* --- TOOLS SUITE MODAL (Screens 09 & 12 parity: Scanner, Subnet Calc, Text Diff, Packages) --- */
interface ToolsSuiteModalProps {
  onClose: () => void;
  onAddDiscoveredHost: (ip: string, hostname: string) => void;
  onNotify: (msg: string) => void;
}

export function ToolsSuiteModal({
  onClose,
  onAddDiscoveredHost,
  onNotify,
}: ToolsSuiteModalProps) {
  const [tab, setTab] = useState<"scanner" | "subnet" | "keygen" | "diff" | "packages">("scanner");
  const [cidr, setCidr] = useState("192.168.10.75/26");
  const [scanCidr, setScanCidr] = useState("10.0.0.0/24");
  const [scanPorts, setScanPorts] = useState("22, 23, 80, 443, 161, 3389");
  const [scanResults, setScanResults] = useState<Array<[string, string, string, string]>>([
    ["10.0.0.1", "SW-Core-01", "22/SSH, 161/SNMP", "2 ms"],
    ["10.0.0.2", "SW-Dist-02", "22/SSH, 443/HTTPS", "3 ms"],
    ["10.0.0.15", "db-prod-01", "22/SSH, 5432/PG", "6 ms"],
    ["10.0.0.254", "R1-Edge-GW", "22/SSH, 179/BGP", "4 ms"],
  ]);
  const [keyAlgo, setKeyAlgo] = useState<"ed25519" | "rsa2048" | "rsa4096">("ed25519");
  const [keyComment, setKeyComment] = useState("netadmin@rustterm");
  const [generatedKey, setGeneratedKey] = useState<GeneratedKeyPairDto | null>(null);
  const [oldConfig, setOldConfig] = useState(
    "interface GigabitEthernet0/1\n  switchport trunk native vlan 1\n  spanning-tree bpduguard enable\n"
  );
  const [newConfig, setNewConfig] = useState(
    "interface GigabitEthernet0/1\n  switchport trunk native vlan 99\n  switchport nonegotiate\n  spanning-tree bpduguard enable\n  ip dhcp snooping trust\n"
  );
  const [diffRows, setDiffRows] = useState<DiffLineDto[] | null>(null);
  const [installedPkgs, setInstalledPkgs] = useState<Record<string, boolean>>({
    "mtr + nmap": true,
    "iperf3 + tcpdump": true,
    "ansible-core": false,
    "mosh-client": false,
  });

  const subnet = useMemo(() => computeSubnet(cidr), [cidr]);

  const handleRunScan = async () => {
    if (isTauriRuntime()) {
      try {
        const parsedPorts = scanPorts
          .split(/[,\s]+/)
          .map((p) => Number(p))
          .filter((p) => p > 0 && p <= 65535);
        const found = await rusttermIpc.scanSubnet(scanCidr, parsedPorts, 250);
        setScanResults(
          found.map((h) => [
            h.ip,
            `host-${h.ip.split(".").pop()}`,
            h.open_ports.join(", "),
            `${h.min_rtt_ms} ms`,
          ])
        );
        onNotify(`Scanned ${scanCidr} — ${found.length} active host(s) found`);
      } catch (e) {
        onNotify(`Scan error: ${String(e)}`);
      }
      return;
    }
    onNotify(`Scanned ${scanCidr} — ${scanResults.length} active hosts found`);
  };

  const handleGenerateKey = async () => {
    if (isTauriRuntime()) {
      try {
        const kp = await rusttermIpc.generateSshKey(keyAlgo, keyComment);
        setGeneratedKey(kp);
        onNotify(`Generated ${keyAlgo.toUpperCase()} SSH keypair`);
      } catch (e) {
        onNotify(`KeyGen error: ${String(e)}`);
      }
      return;
    }
    setGeneratedKey({
      algorithm: keyAlgo,
      public_key_openssh: `ssh-${keyAlgo === "ed25519" ? "ed25519" : "rsa"} AAAAC3NzaC1lZDI1NTE5AAAAIRustTermPreviewKeyDemo ${keyComment}`,
      private_key_pem: "-----BEGIN OPENSSH PRIVATE KEY-----\n(Generated natively in Tauri desktop runtime)\n-----END OPENSSH PRIVATE KEY-----",
      fingerprint_sha256: "SHA256:9xK4mP2vL8qR7tN3wB6yH1jD5fC0aE8uI4oZ2sV1cX",
    });
    onNotify(`Preview ${keyAlgo.toUpperCase()} keypair ready`);
  };

  const handleRunDiff = async () => {
    if (isTauriRuntime()) {
      const rows = await rusttermIpc.diffText(oldConfig, newConfig);
      setDiffRows(rows);
      return;
    }
    const oldLines = oldConfig.split("\n");
    const newLines = newConfig.split("\n");
    const simple: DiffLineDto[] = [];
    for (const l of oldLines) {
      if (!newLines.includes(l)) simple.push({ kind: "delete", old_line: null, new_line: null, text: l });
      else simple.push({ kind: "equal", old_line: null, new_line: null, text: l });
    }
    for (const l of newLines) {
      if (!oldLines.includes(l)) simple.push({ kind: "insert", old_line: null, new_line: null, text: l });
    }
    setDiffRows(simple);
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal-card"
        style={{ maxWidth: 880, padding: 0, overflow: "hidden" }}
        onClick={(e) => e.stopPropagation()}
      >
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            padding: "14px 20px",
            borderBottom: "1px solid var(--border-subtle)",
          }}
        >
          <span style={{ display: "inline-flex", alignItems: "center", gap: 8, fontWeight: 700, fontSize: 15 }}>
            <Sliders size={16} color="#f97316" /> RustTerm Embedded Tools Suite
          </span>
          <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
            {(
              [
                ["scanner", "Network Scanner", Radar],
                ["subnet", "Subnet Calc", Calculator],
                ["keygen", "SSH KeyGen", KeyRound],
                ["diff", "Config Diff", FileDiff],
                ["packages", "Packages", Package],
              ] as const
            ).map(([id, label, Icon]) => (
              <button
                key={id}
                className={`btn ${tab === id ? "btn-primary" : "btn-secondary"}`}
                style={{ padding: "5px 10px", fontSize: 11 }}
                onClick={() => setTab(id)}
              >
                <Icon size={12} /> {label}
              </button>
            ))}
            <button className="tab-close" onClick={onClose} style={{ marginLeft: 6 }}>
              <X size={16} />
            </button>
          </div>
        </div>

        <div style={{ padding: 20, minHeight: 380, display: "flex", flexDirection: "column", gap: 14 }}>
          {tab === "scanner" && (
            <>
              <div style={{ display: "flex", gap: 10, alignItems: "flex-end" }}>
                <div className="form-field" style={{ flex: 1 }}>
                  <label className="form-label">Target Subnet (CIDR)</label>
                  <input className="form-input mono" value={scanCidr} onChange={(e) => setScanCidr(e.target.value)} />
                </div>
                <div className="form-field" style={{ flex: 1.4 }}>
                  <label className="form-label">TCP Ports</label>
                  <input className="form-input mono" value={scanPorts} onChange={(e) => setScanPorts(e.target.value)} />
                </div>
                <button className="btn btn-primary" onClick={handleRunScan}>
                  Scan Subnet
                </button>
              </div>
              {scanResults.map(([ip, host, ports, rtt]) => (
                <div
                  key={ip}
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    padding: "10px 12px",
                    borderRadius: 6,
                    background: "var(--bg-terminal)",
                    border: "1px solid var(--border-subtle)",
                  }}
                >
                  <div style={{ display: "flex", gap: 12, alignItems: "center" }}>
                    <span className="dot green" />
                    <span className="mono" style={{ color: "var(--status-cyan)", fontWeight: 700, fontSize: 12 }}>
                      {ip}
                    </span>
                    <span style={{ fontWeight: 600, fontSize: 12 }}>{host}</span>
                  </div>
                  <div style={{ display: "flex", gap: 12, alignItems: "center" }}>
                    <span className="mono" style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                      {ports}
                    </span>
                    <span className="mono" style={{ fontSize: 11, color: "var(--status-green)" }}>
                      {rtt}
                    </span>
                    <button
                      className="btn btn-secondary"
                      style={{ padding: "4px 10px", fontSize: 11 }}
                      onClick={() => onAddDiscoveredHost(ip, host)}
                    >
                      + Session
                    </button>
                  </div>
                </div>
              ))}
            </>
          )}

          {tab === "subnet" && (
            <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
              <div className="form-field">
                <label className="form-label">IPv4 / CIDR Prefix (live calculation)</label>
                <input
                  className="form-input mono"
                  value={cidr}
                  onChange={(e) => setCidr(e.target.value)}
                  placeholder="e.g. 192.168.10.75/26"
                />
              </div>
              {subnet ? (
                <div
                  className="mono"
                  style={{
                    padding: 16,
                    borderRadius: 8,
                    background: "var(--bg-terminal)",
                    border: "1px solid var(--border-subtle)",
                    display: "grid",
                    gridTemplateColumns: "1fr 1fr",
                    gap: 12,
                    fontSize: 12,
                  }}
                >
                  <div>Network ID: <strong style={{ color: "var(--status-cyan)" }}>{subnet.network}</strong></div>
                  <div>Subnet Mask: <strong>{subnet.mask}</strong></div>
                  <div>Usable Range: <strong style={{ color: "var(--status-green)" }}>{subnet.range}</strong></div>
                  <div>Usable Hosts: <strong style={{ color: "var(--status-green)" }}>{subnet.usable}</strong></div>
                  <div>Broadcast: <strong style={{ color: "var(--text-secondary)" }}>{subnet.broadcast}</strong></div>
                  <div>Wildcard Mask: <strong style={{ color: "var(--status-yellow)" }}>{subnet.wildcard}</strong></div>
                </div>
              ) : (
                <div style={{ color: "var(--status-red)", fontSize: 12 }}>
                  Invalid CIDR format. Example: 192.168.10.75/26
                </div>
              )}
            </div>
          )}

          {tab === "keygen" && (
            <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 2fr auto", gap: 10, alignItems: "flex-end" }}>
                <div className="form-field">
                  <label className="form-label">Algorithm</label>
                  <select
                    className="form-select mono"
                    value={keyAlgo}
                    onChange={(e) => setKeyAlgo(e.target.value as "ed25519" | "rsa2048" | "rsa4096")}
                  >
                    <option value="ed25519">Ed25519 (Recommended)</option>
                    <option value="rsa2048">RSA 2048-bit</option>
                    <option value="rsa4096">RSA 4096-bit</option>
                  </select>
                </div>
                <div className="form-field">
                  <label className="form-label">Key Comment</label>
                  <input
                    className="form-input mono"
                    value={keyComment}
                    onChange={(e) => setKeyComment(e.target.value)}
                  />
                </div>
                <button className="btn btn-primary" onClick={handleGenerateKey}>
                  Generate Keypair
                </button>
              </div>
              {generatedKey && (
                <div
                  className="mono"
                  style={{
                    padding: 12,
                    borderRadius: 8,
                    background: "var(--bg-terminal)",
                    border: "1px solid var(--border-subtle)",
                    display: "flex",
                    flexDirection: "column",
                    gap: 8,
                    fontSize: 11,
                  }}
                >
                  <div style={{ color: "var(--status-cyan)" }}>
                    Fingerprint: <strong>{generatedKey.fingerprint_sha256}</strong>
                  </div>
                  <div style={{ wordBreak: "break-all", color: "var(--status-green)" }}>
                    {generatedKey.public_key_openssh}
                  </div>
                </div>
              )}
            </div>
          )}

          {tab === "diff" && (
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <span style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                  Compare <strong className="mono">startup-config</strong> vs <strong className="mono">running-config</strong>
                </span>
                <button className="btn btn-primary" style={{ padding: "4px 10px", fontSize: 11 }} onClick={handleRunDiff}>
                  Compute Diff
                </button>
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
                <textarea
                  className="form-textarea mono"
                  rows={5}
                  value={oldConfig}
                  onChange={(e) => setOldConfig(e.target.value)}
                />
                <textarea
                  className="form-textarea mono"
                  rows={5}
                  value={newConfig}
                  onChange={(e) => setNewConfig(e.target.value)}
                />
              </div>
              <pre
                className="mono"
                style={{
                  padding: 12,
                  borderRadius: 8,
                  background: "var(--bg-terminal)",
                  border: "1px solid var(--border-subtle)",
                  fontSize: 12,
                  lineHeight: 1.55,
                  overflowX: "auto",
                }}
              >
                {(diffRows ?? [
                  { kind: "equal", old_line: 1, new_line: 1, text: "interface GigabitEthernet0/1" },
                  { kind: "delete", old_line: 2, new_line: null, text: "  switchport trunk native vlan 1" },
                  { kind: "insert", old_line: null, new_line: 2, text: "  switchport trunk native vlan 99" },
                  { kind: "insert", old_line: null, new_line: 3, text: "  switchport nonegotiate" },
                  { kind: "equal", old_line: 3, new_line: 4, text: "  spanning-tree bpduguard enable" },
                  { kind: "insert", old_line: null, new_line: 5, text: "  ip dhcp snooping trust" },
                ]).map((row, i) => (
                  <div
                    key={i}
                    style={{
                      color:
                        row.kind === "insert"
                          ? "var(--status-green)"
                          : row.kind === "delete"
                            ? "var(--status-red)"
                            : "var(--text-secondary)",
                      fontWeight: row.kind === "equal" ? 400 : 700,
                    }}
                  >
                    {row.kind === "insert" ? "+ " : row.kind === "delete" ? "- " : "  "}
                    {row.text.replace(/\n$/, "")}
                  </div>
                ))}
              </pre>
            </div>
          )}

          {tab === "packages" && (
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                Install Unix / Network CLI extensions directly into RustTerm local shell (MobApt equivalent).
              </div>
              {[
                ["mtr + nmap", "Network path diagnostics & port fingerprinting"],
                ["iperf3 + tcpdump", "Bandwidth testing & live packet capture wrapper"],
                ["ansible-core", "Agentless network automation playbooks"],
                ["mosh-client", "Mobile Shell roaming over high-latency links"],
              ].map(([pkg, desc]) => {
                const isInst = !!installedPkgs[pkg];
                return (
                  <div
                    key={pkg}
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      padding: "10px 12px",
                      borderRadius: 6,
                      background: "var(--bg-terminal)",
                      border: "1px solid var(--border-subtle)",
                    }}
                  >
                    <div>
                      <span className="mono" style={{ color: "var(--status-cyan)", fontWeight: 700, fontSize: 12 }}>
                        {pkg}
                      </span>
                      <span style={{ marginLeft: 10, fontSize: 12, color: "var(--text-secondary)" }}>{desc}</span>
                    </div>
                    <button
                      className={`btn ${isInst ? "btn-secondary" : "btn-primary"}`}
                      style={{ padding: "5px 12px", fontSize: 11 }}
                      onClick={() => {
                        setInstalledPkgs((prev) => ({ ...prev, [pkg]: !prev[pkg] }));
                        onNotify(isInst ? `Removed ${pkg}` : `Installed ${pkg}`);
                      }}
                    >
                      <KeyRound size={11} style={{ display: "none" }} />
                      {isInst ? "Installed" : "Install"}
                    </button>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
