import { useEffect, useMemo, useRef, useState } from "react";
import {
  Calculator,
  Copy,
  Download,
  FileDiff,
  KeyRound,
  Package,
  Radar,
  Settings2,
  Sliders,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import {
  isTauriRuntime,
  rusttermIpc,
  type AppSettingsDto,
  type DiffLineDto,
  type GeneratedKeyPairDto,
  type HostScanDto,
  type KnownHostDto,
  type PackageCatalogItemDto,
  type X11EnvDto,
} from "../lib/ipc";
import type { ExportFileResult, ImportSummary } from "../types/rustterm";

const MAX_IMPORT_FILE_BYTES = 16 * 1024 * 1024;
const B64_CHUNK_SIZE = 8192;

function bytesToBase64Chunked(bytes: Uint8Array): string {
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i += B64_CHUNK_SIZE) {
    const slice = bytes.subarray(i, Math.min(i + B64_CHUNK_SIZE, bytes.length));
    let bin = "";
    for (let j = 0; j < slice.length; j += 1) {
      bin += String.fromCharCode(slice[j]);
    }
    parts.push(bin);
  }
  return btoa(parts.join(""));
}

function formatSizeBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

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

/* --- SETTINGS MODAL --- */
interface SettingsModalProps {
  syntaxHighlight: boolean;
  loggingEnabled: boolean;
  initialSection?: string;
  vaultUnlocked?: boolean;
  appSettings?: AppSettingsDto;
  onSettingsUpdated?: (settings: AppSettingsDto) => void;
  onToggleHighlight: () => void;
  onToggleLogging: () => void;
  onWorkspaceImported?: () => Promise<void> | void;
  onClose: () => void;
  onSaved: (msg: string) => void;
}

export function SettingsModal({
  syntaxHighlight,
  loggingEnabled,
  initialSection = "terminal",
  vaultUnlocked = false,
  appSettings,
  onSettingsUpdated,
  onToggleHighlight,
  onToggleLogging,
  onWorkspaceImported,
  onClose,
  onSaved,
}: SettingsModalProps) {
  const [section, setSection] = useState(initialSection);
  const [fontSize, setFontSize] = useState(String(appSettings?.font_size ?? 13));
  const [scrollback, setScrollback] = useState(String(appSettings?.scrollback_lines ?? 10000));
  const [vaultTimeout, setVaultTimeout] = useState(String(appSettings?.vault_autolock_minutes ?? 15));
  const [copyOnSelect, setCopyOnSelect] = useState(appSettings?.copy_on_select ?? true);
  const [strictTofu, setStrictTofu] = useState(appSettings?.strict_tofu ?? false);
  const [x11Bridge, setX11Bridge] = useState(false);
  const [knownHosts, setKnownHosts] = useState<KnownHostDto[]>([]);
  const [newMasterPw, setNewMasterPw] = useState("");
  const [x11Info, setX11Info] = useState<X11EnvDto | null>(null);
  const [bundleName, setBundleName] = useState("RTermus Profile");
  const [exportFormat, setExportFormat] = useState<"enc" | "json">("enc");
  const [bundlePass, setBundlePass] = useState("");
  const [includeSecrets, setIncludeSecrets] = useState(false);
  const [exportDir, setExportDir] = useState("");
  const [exportBusy, setExportBusy] = useState(false);
  const [exportResult, setExportResult] = useState<ExportFileResult | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);

  const importFileInputRef = useRef<HTMLInputElement | null>(null);
  const [importFileName, setImportFileName] = useState<string | null>(null);
  const [importFileBytes, setImportFileBytes] = useState<number>(0);
  const [importDetectedFormat, setImportDetectedFormat] = useState<"auto" | "enc" | "json">("auto");
  const [importContent, setImportContent] = useState("");
  const [showPasteFallback, setShowPasteFallback] = useState(false);
  const [importPass, setImportPass] = useState("");
  const [importBusy, setImportBusy] = useState(false);
  const [importSummary, setImportSummary] = useState<ImportSummary | null>(null);
  const [importError, setImportError] = useState<string | null>(null);

  useEffect(() => {
    setSection(initialSection);
  }, [initialSection]);

  // Scrub secret inputs whenever Vault locks
  useEffect(() => {
    if (!vaultUnlocked) {
      setNewMasterPw("");
      setBundlePass("");
      setImportPass("");
      setImportContent("");
      setIncludeSecrets(false);
    }
  }, [vaultUnlocked]);

  // Load persisted backend settings on mount
  useEffect(() => {
    if (!isTauriRuntime()) return;
    rusttermIpc
      .getAppSettings()
      .then((s) => {
        setStrictTofu(s.strict_tofu);
        setVaultTimeout(String(s.vault_autolock_minutes));
        setFontSize(String(s.font_size));
        setScrollback(String(s.scrollback_lines));
        setCopyOnSelect(s.copy_on_select);
      })
      .catch(() => {});
  }, []);

  const handleCloseClean = () => {
    setNewMasterPw("");
    setBundlePass("");
    setImportPass("");
    setImportContent("");
    onClose();
  };

  useEffect(() => {
    if (!isTauriRuntime()) return;
    if (section === "ssh") {
      rusttermIpc.listKnownHosts().then(setKnownHosts).catch(() => {});
    } else if (section === "x11") {
      rusttermIpc.detectX11().then(setX11Info).catch(() => {});
    } else if (section === "customizer" && !exportDir) {
      rusttermIpc
        .localDefaultDirs()
        .then((dirs) => {
          if (dirs.downloads_dir) setExportDir(dirs.downloads_dir);
        })
        .catch(() => {});
    }
  }, [section, exportDir]);

  const navItems = [
    ["general", "General & Startup"],
    ["terminal", "Terminal & Appearance"],
    ["ssh", "SSH & Host Keys"],
    ["vault", "Vault & Master Password"],
    ["sftp", "SFTP & External Editor"],
    ["x11", "X11 & Display Server"],
    ["customizer", "Export & Import"],
  ];

  const effectiveImportIsEnc = useMemo(() => {
    if (importDetectedFormat === "enc") return true;
    if (importDetectedFormat === "json") return false;
    const trimmed = importContent.trim();
    if (!trimmed) return false;
    return !trimmed.startsWith("{");
  }, [importDetectedFormat, importContent]);

  const handleSelectImportFile = async (file: File | null) => {
    setImportError(null);
    setImportSummary(null);
    if (!file) return;
    if (file.size > MAX_IMPORT_FILE_BYTES) {
      setImportError("Selected file exceeds the 16 MiB import limit.");
      return;
    }
    try {
      const lower = file.name.toLowerCase();
      if (lower.endsWith(".json")) {
        const text = await file.text();
        setImportContent(text);
        setImportDetectedFormat("json");
      } else {
        const buf = await file.arrayBuffer();
        const bytes = new Uint8Array(buf);
        const looksJson =
          bytes.length > 0 &&
          new TextDecoder("utf-8", { fatal: false }).decode(bytes.subarray(0, 64)).trimStart().startsWith("{");
        if (looksJson && !lower.endsWith(".enc")) {
          setImportContent(new TextDecoder("utf-8").decode(bytes));
          setImportDetectedFormat("json");
        } else {
          setImportContent(bytesToBase64Chunked(bytes));
          setImportDetectedFormat("enc");
        }
      }
      setImportFileName(file.name);
      setImportFileBytes(file.size);
    } catch (e) {
      setImportError(`Failed to read file: ${String(e)}`);
    }
  };

  return (
    <div className="modal-backdrop" onClick={handleCloseClean}>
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
            <Settings2 size={16} color="#f97316" /> RTermus Settings
          </span>
          <button className="tab-close" onClick={handleCloseClean}>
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
                    label: "Terminal Syntax Highlighting (ANSI-safe)",
                    desc: "Highlight IPv4 addresses, interface status, warnings, and errors",
                    checked: syntaxHighlight,
                    toggle: onToggleHighlight,
                  },
                  {
                    label: "Automatic Session Logging",
                    desc: "Write clean ANSI-stripped logs to OS application logs directory",
                    checked: loggingEnabled,
                    toggle: onToggleLogging,
                  },
                  {
                    label: "Copy on Select & Right-Click Paste",
                    desc: "Terminal mouse selection behavior",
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
                    <div style={{ fontSize: 12, fontWeight: 600 }}>
                      Reject Unknown SSH Host Keys Automatically (Strict TOFU)
                    </div>
                    <div style={{ fontSize: 10, color: "var(--text-muted)" }}>
                      Mismatched host keys (MITM) are always blocked. Enable this to also reject unrecognized new hosts without prompting.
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
                  Trusted Known Hosts ({knownHosts.length})
                </div>
                {knownHosts.length === 0 ? (
                  <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
                    No trusted SSH host keys stored yet. Connect to an SSH host to record its fingerprint.
                  </div>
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
                        try {
                          await rusttermIpc.vaultRotatePassword(newMasterPw);
                          setNewMasterPw("");
                          onSaved("Master password rotated successfully");
                        } catch (e) {
                          onSaved(`Rotate failed: ${String(e)}`);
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
                    <div style={{ fontSize: 12, fontWeight: 600 }}>X11 Forwarding Bridge</div>
                    <div style={{ fontSize: 10, color: "var(--text-muted)" }}>
                      {x11Info?.provider_hint ?? "Detecting host display environment..."}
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
                  Status: {x11Info ? (x11Info.available ? "Available" : "Not detected") : "Unavailable"} · DISPLAY: {x11Info?.display ?? "(unset)"}
                </div>
              </div>
            )}

            {section === "customizer" && (
              <div className="config-io-grid">
                <div className="config-io-card">
                  <div className="config-io-title">
                    <Download size={14} color="#f97316" />
                    <span>Export Workspace</span>
                  </div>
                  <div style={{ fontSize: 11, color: "var(--text-muted)" }}>
                    Includes folders, sessions, jump-host chains, tunnels, snippets, and macros.
                  </div>

                  <div className="form-field">
                    <label className="form-label" htmlFor="export-profile-name">
                      Profile Name
                    </label>
                    <input
                      id="export-profile-name"
                      className="form-input"
                      value={bundleName}
                      onChange={(e) => setBundleName(e.target.value)}
                    />
                  </div>

                  <div className="form-field">
                    <span className="form-label">Export Format</span>
                    <div style={{ display: "flex", gap: 6 }}>
                      <button
                        type="button"
                        className={`btn ${exportFormat === "enc" ? "btn-primary" : "btn-secondary"}`}
                        style={{ flex: 1, padding: "6px 8px", fontSize: 11 }}
                        onClick={() => {
                          setExportFormat("enc");
                          setExportError(null);
                        }}
                      >
                        Encrypted (.rustterm.enc)
                      </button>
                      <button
                        type="button"
                        className={`btn ${exportFormat === "json" ? "btn-primary" : "btn-secondary"}`}
                        style={{ flex: 1, padding: "6px 8px", fontSize: 11 }}
                        onClick={() => {
                          setExportFormat("json");
                          setIncludeSecrets(false);
                          setExportError(null);
                        }}
                      >
                        Plain JSON (.json, no secrets)
                      </button>
                    </div>
                  </div>

                  {exportFormat === "enc" && (
                    <>
                      <div className="form-field">
                        <label className="form-label" htmlFor="export-passphrase">
                          Encryption Passphrase (min 12 characters)
                        </label>
                        <input
                          id="export-passphrase"
                          type="password"
                          className="form-input mono"
                          value={bundlePass}
                          onChange={(e) => setBundlePass(e.target.value)}
                        />
                      </div>

                      <label
                        style={{
                          display: "flex",
                          alignItems: "center",
                          gap: 8,
                          fontSize: 12,
                          color: vaultUnlocked ? "var(--text-primary)" : "var(--text-muted)",
                        }}
                      >
                        <input
                          type="checkbox"
                          checked={vaultUnlocked && includeSecrets}
                          disabled={!vaultUnlocked}
                          onChange={(e) => setIncludeSecrets(e.target.checked)}
                          style={{ accentColor: "#f97316" }}
                        />
                        Include saved passwords &amp; SSH keys
                      </label>
                      {!vaultUnlocked && (
                        <div style={{ fontSize: 11, color: "var(--status-yellow)" }}>
                          Unlock Vault first to include passwords &amp; SSH keys. Secret-stripped export works while locked.
                        </div>
                      )}
                    </>
                  )}

                  <div className="form-field">
                    <label className="form-label" htmlFor="export-dest-dir">
                      Destination Folder
                    </label>
                    <input
                      id="export-dest-dir"
                      className="form-input mono"
                      value={exportDir}
                      onChange={(e) => setExportDir(e.target.value)}
                    />
                  </div>

                  <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                    <button
                      type="button"
                      className="btn btn-primary"
                      disabled={exportBusy}
                      onClick={async () => {
                        setExportError(null);
                        setExportResult(null);
                        if (exportFormat === "enc" && bundlePass.length < 12) {
                          setExportError("Encryption passphrase must be at least 12 characters for .rustterm.enc export.");
                          return;
                        }
                        if (!isTauriRuntime()) {
                          setExportError("Native Tauri runtime required to write export files.");
                          return;
                        }
                        setExportBusy(true);
                        try {
                          const strip = exportFormat === "json" ? true : !(vaultUnlocked && includeSecrets);
                          const res = await rusttermIpc.exportProfileToFile({
                            profileName: bundleName.trim() || "RTermus Profile",
                            format: exportFormat,
                            passphrase: exportFormat === "enc" ? bundlePass : undefined,
                            stripSecrets: strip,
                            destinationDir: exportDir.trim() || undefined,
                          });
                          setExportResult(res);
                          setBundlePass("");
                          onSaved(`Exported ${res.sessions_count} sessions to ${res.file_path}`);
                        } catch (e) {
                          setExportError(String(e));
                        } finally {
                          setExportBusy(false);
                        }
                      }}
                    >
                      <Download size={13} /> {exportBusy ? "Exporting..." : "Save Export File"}
                    </button>

                    {exportFormat === "enc" && (
                      <button
                        type="button"
                        className="btn btn-secondary"
                        disabled={exportBusy}
                        onClick={async () => {
                          setExportError(null);
                          if (bundlePass.length < 12) {
                            setExportError("Encryption passphrase must be at least 12 characters.");
                            return;
                          }
                          setExportBusy(true);
                          try {
                            const strip = !(vaultUnlocked && includeSecrets);
                            const b64 = await rusttermIpc.exportProfileBundle(
                              bundleName.trim() || "RTermus Profile",
                              bundlePass,
                              strip
                            );
                            await navigator.clipboard?.writeText(b64).catch(() => {});
                            setBundlePass("");
                            onSaved(`Copied encrypted Base64 bundle (${b64.length} chars) to clipboard`);
                          } catch (e) {
                            setExportError(String(e));
                          } finally {
                            setExportBusy(false);
                          }
                        }}
                      >
                        <Copy size={13} /> Copy Base64
                      </button>
                    )}
                  </div>

                  {exportError && (
                    <div style={{ fontSize: 11, color: "var(--status-red)" }}>{exportError}</div>
                  )}
                  {exportResult && (
                    <div className="config-io-summary">
                      <div style={{ fontWeight: 600, color: "var(--status-green)" }}>
                        Saved ({formatSizeBytes(exportResult.bytes_written)})
                      </div>
                      <div className="mono" style={{ fontSize: 10, wordBreak: "break-all" }}>
                        {exportResult.file_path}
                      </div>
                      <div style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                        {exportResult.folders_count} folders · {exportResult.sessions_count} sessions ·{" "}
                        {exportResult.tunnels_count} tunnels · {exportResult.snippets_count} snippets ·{" "}
                        {exportResult.macros_count} macros
                        {exportResult.included_secrets ? " (with encrypted secrets)" : " (secret-free)"}
                      </div>
                    </div>
                  )}
                </div>

                <div className="config-io-card">
                  <div className="config-io-title">
                    <Upload size={14} color="#38bdf8" />
                    <span>Import Workspace</span>
                  </div>
                  <div style={{ fontSize: 11, color: "var(--text-muted)" }}>
                    Merges by UUID without deleting local sessions. Secret-free imports preserve existing local Vault credentials.
                  </div>

                  <input
                    ref={importFileInputRef}
                    type="file"
                    accept=".enc,.json,.rustterm.enc,.rustterm.json"
                    style={{ display: "none" }}
                    onChange={(e) => {
                      const f = e.target.files?.[0] ?? null;
                      handleSelectImportFile(f);
                      e.target.value = "";
                    }}
                  />

                  <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                    <button
                      type="button"
                      className="btn btn-secondary"
                      onClick={() => importFileInputRef.current?.click()}
                    >
                      <Upload size={13} /> Choose .rustterm.enc or .json File
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary"
                      style={{ fontSize: 11, padding: "6px 10px" }}
                      onClick={() => setShowPasteFallback((v) => !v)}
                    >
                      {showPasteFallback ? "Hide Paste Box" : "Or Paste Content"}
                    </button>
                    {importFileName && (
                      <button
                        type="button"
                        className="tab-close"
                        title="Clear selected file"
                        onClick={() => {
                          setImportFileName(null);
                          setImportFileBytes(0);
                          setImportContent("");
                          setImportDetectedFormat("auto");
                          setImportSummary(null);
                          setImportError(null);
                        }}
                      >
                        <X size={13} />
                      </button>
                    )}
                  </div>

                  {importFileName && (
                    <div className="mono" style={{ fontSize: 11, color: "var(--status-cyan)" }}>
                      Selected: {importFileName} ({formatSizeBytes(importFileBytes)}) ·{" "}
                      {importDetectedFormat.toUpperCase()}
                    </div>
                  )}

                  {showPasteFallback && (
                    <div className="form-field">
                      <label className="form-label" htmlFor="import-paste-content">
                        Or Paste JSON / Encrypted Base64 Bundle
                      </label>
                      <textarea
                        id="import-paste-content"
                        className="form-input mono"
                        rows={4}
                        value={importContent}
                        onChange={(e) => {
                          setImportContent(e.target.value);
                          setImportFileName(null);
                          setImportDetectedFormat("auto");
                          setImportError(null);
                        }}
                      />
                    </div>
                  )}

                  {effectiveImportIsEnc && (
                    <>
                      <div className="form-field">
                        <label className="form-label" htmlFor="import-passphrase">
                          Decryption Passphrase (.rustterm.enc)
                        </label>
                        <input
                          id="import-passphrase"
                          type="password"
                          className="form-input mono"
                          value={importPass}
                          onChange={(e) => setImportPass(e.target.value)}
                        />
                      </div>
                      {!vaultUnlocked && (
                        <div style={{ fontSize: 11, color: "var(--status-yellow)" }}>
                          Vault is locked: secret-stripped bundles import normally, but bundles containing passwords or SSH keys require unlocking Vault first.
                        </div>
                      )}
                    </>
                  )}

                  <button
                    type="button"
                    className="btn btn-primary"
                    style={{ width: "fit-content" }}
                    disabled={importBusy || !importContent.trim()}
                    onClick={async () => {
                      setImportError(null);
                      setImportSummary(null);
                      if (!isTauriRuntime()) {
                        setImportError("Native Tauri runtime required to import configurations.");
                        return;
                      }
                      if (effectiveImportIsEnc && !importPass) {
                        setImportError("Enter the decryption passphrase for this .rustterm.enc bundle.");
                        return;
                      }
                      setImportBusy(true);
                      try {
                        const summary = await rusttermIpc.importProfileFromContent({
                          format: importDetectedFormat,
                          content: importContent,
                          passphrase: effectiveImportIsEnc ? importPass : undefined,
                        });
                        setImportSummary(summary);
                        setImportPass("");
                        setImportContent("");
                        setImportFileName(null);
                        setImportFileBytes(0);
                        await onWorkspaceImported?.();
                        onSaved(
                          `Imported "${summary.profile_name}": ${summary.sessions_imported} sessions, ${summary.macros_imported} macros`
                        );
                      } catch (e) {
                        setImportError(String(e));
                      } finally {
                        setImportBusy(false);
                      }
                    }}
                  >
                    <Upload size={13} /> {importBusy ? "Importing..." : "Import Configuration"}
                  </button>

                  {importError && (
                    <div style={{ fontSize: 11, color: "var(--status-red)" }}>{importError}</div>
                  )}
                  {importSummary && (
                    <div className="config-io-summary">
                      <div style={{ fontWeight: 600, color: "var(--status-green)" }}>
                        Imported &ldquo;{importSummary.profile_name}&rdquo; (v{importSummary.schema_version})
                      </div>
                      <div style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                        {importSummary.folders_imported} folders · {importSummary.sessions_imported} sessions ·{" "}
                        {importSummary.ssh_keys_imported} SSH keys · {importSummary.tunnels_imported} tunnels ·{" "}
                        {importSummary.snippets_imported} snippets · {importSummary.macros_imported} macros
                      </div>
                    </div>
                  )}
                </div>
              </div>
            )}

            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, marginTop: "auto" }}>
              <button className="btn btn-secondary" onClick={handleCloseClean}>
                Cancel
              </button>
              <button
                className="btn btn-primary"
                onClick={async () => {
                  const nextSettings: AppSettingsDto = {
                    strict_tofu: strictTofu,
                    vault_autolock_minutes: Math.max(0, Math.min(1440, Number(vaultTimeout) || 15)),
                    font_size: Math.max(9, Math.min(28, Number(fontSize) || 13)),
                    scrollback_lines: Math.max(500, Math.min(100000, Number(scrollback) || 10000)),
                    copy_on_select: copyOnSelect,
                  };
                  if (isTauriRuntime()) {
                    try {
                      const saved = await rusttermIpc.saveAppSettings(nextSettings);
                      onSettingsUpdated?.(saved);
                    } catch (err) {
                      onSaved(`Failed to save settings: ${String(err)}`);
                      return;
                    }
                  } else {
                    onSettingsUpdated?.(nextSettings);
                  }
                  onSaved("Settings saved and applied");
                  handleCloseClean();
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

/* --- TOOLS SUITE MODAL (100% Live Backend Powered — Zero Dummy Data) --- */
interface ToolsSuiteModalProps {
  vaultUnlocked?: boolean;
  onClose: () => void;
  onAddDiscoveredHost: (ip: string, hostname: string) => void;
  onNotify: (msg: string) => void;
}

export function ToolsSuiteModal({
  vaultUnlocked = true,
  onClose,
  onAddDiscoveredHost,
  onNotify,
}: ToolsSuiteModalProps) {
  const [tab, setTab] = useState<"scanner" | "subnet" | "keygen" | "diff" | "packages">("scanner");
  const [cidr, setCidr] = useState("");
  const [scanCidr, setScanCidr] = useState("");
  const [scanPorts, setScanPorts] = useState("22, 23, 80, 443, 3389");
  const [scanning, setScanning] = useState(false);
  const [scanResults, setScanResults] = useState<HostScanDto[]>([]);
  const [keyAlgo, setKeyAlgo] = useState<"ed25519" | "rsa2048" | "rsa4096">("ed25519");
  const [keyComment, setKeyComment] = useState("");
  const [keyPassphrase, setKeyPassphrase] = useState("");
  const [generatedKey, setGeneratedKey] = useState<GeneratedKeyPairDto | null>(null);
  const [oldConfig, setOldConfig] = useState("");
  const [newConfig, setNewConfig] = useState("");
  const [diffRows, setDiffRows] = useState<DiffLineDto[]>([]);
  const [packages, setPackages] = useState<PackageCatalogItemDto[]>([]);

  const subnet = useMemo(() => (cidr.trim() ? computeSubnet(cidr) : null), [cidr]);

  useEffect(() => {
    if (tab === "packages" && isTauriRuntime()) {
      rusttermIpc.listPackages().then(setPackages).catch(() => {});
    }
  }, [tab]);

  useEffect(() => {
    if (!vaultUnlocked) {
      setKeyPassphrase("");
      setGeneratedKey(null);
    }
  }, [vaultUnlocked]);

  const handleCloseTools = () => {
    setKeyPassphrase("");
    setGeneratedKey(null);
    onClose();
  };

  const handleRunScan = async () => {
    if (!scanCidr.trim()) {
      onNotify("Enter a target subnet CIDR first");
      return;
    }
    setScanning(true);
    try {
      const parsedPorts = scanPorts
        .split(/[,\s]+/)
        .map((p) => Number(p))
        .filter((p) => p > 0 && p <= 65535);
      const found = await rusttermIpc.scanSubnet(scanCidr.trim(), parsedPorts, 250);
      setScanResults(found);
      onNotify(`Scanned ${scanCidr.trim()} — ${found.length} active host(s) found`);
    } catch (e) {
      onNotify(`Scan error: ${String(e)}`);
    } finally {
      setScanning(false);
    }
  };

  const handleGenerateKey = async () => {
    try {
      const kp = await rusttermIpc.generateSshKey(
        keyAlgo,
        keyComment.trim() || "user@rtermus",
        keyPassphrase || undefined
      );
      setGeneratedKey(kp);
      setKeyPassphrase("");
      onNotify(`Generated ${keyAlgo.toUpperCase()} SSH keypair`);
    } catch (e) {
      onNotify(`KeyGen error: ${String(e)}`);
    }
  };

  const handleRunDiff = async () => {
    try {
      const rows = await rusttermIpc.diffText(oldConfig, newConfig);
      setDiffRows(rows);
    } catch (e) {
      onNotify(`Diff error: ${String(e)}`);
    }
  };

  return (
    <div className="modal-backdrop" onClick={handleCloseTools}>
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
            <Sliders size={16} color="#f97316" /> RTermus Embedded Tools Suite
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
            <button className="tab-close" onClick={handleCloseTools} style={{ marginLeft: 6 }}>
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
                  <input
                    className="form-input mono"
                    value={scanCidr}
                    onChange={(e) => setScanCidr(e.target.value)}
                  />
                </div>
                <div className="form-field" style={{ flex: 1.4 }}>
                  <label className="form-label">TCP Ports</label>
                  <input className="form-input mono" value={scanPorts} onChange={(e) => setScanPorts(e.target.value)} />
                </div>
                <button className="btn btn-primary" disabled={scanning} onClick={handleRunScan}>
                  {scanning ? "Scanning..." : "Scan Subnet"}
                </button>
              </div>
              {scanResults.length === 0 ? (
                <div style={{ fontSize: 12, color: "var(--text-muted)", padding: "12px 0" }}>
                  Enter a CIDR range and click <strong>Scan Subnet</strong> to probe active TCP hosts on your network.
                </div>
              ) : (
                scanResults.map((h) => (
                  <div
                    key={h.ip}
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
                        {h.ip}
                      </span>
                    </div>
                    <div style={{ display: "flex", gap: 12, alignItems: "center" }}>
                      <span className="mono" style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                        Ports: {h.open_ports.join(", ")}
                      </span>
                      <span className="mono" style={{ fontSize: 11, color: "var(--status-green)" }}>
                        {h.min_rtt_ms} ms
                      </span>
                      <button
                        className="btn btn-secondary"
                        style={{ padding: "4px 10px", fontSize: 11 }}
                        onClick={() => onAddDiscoveredHost(h.ip, h.ip)}
                      >
                        + Session
                      </button>
                    </div>
                  </div>
                ))
              )}
            </>
          )}

          {tab === "subnet" && (
            <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
              <div className="form-field">
                <label className="form-label">IPv4 / CIDR Prefix</label>
                <input
                  className="form-input mono"
                  value={cidr}
                  onChange={(e) => setCidr(e.target.value)}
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
              ) : cidr.trim() ? (
                <div style={{ color: "var(--status-red)", fontSize: 12 }}>
                  Invalid CIDR format.
                </div>
              ) : (
                <div style={{ color: "var(--text-muted)", fontSize: 12 }}>
                  Enter an IPv4 CIDR address to compute network, mask, wildcard, broadcast, and usable host range.
                </div>
              )}
            </div>
          )}

          {tab === "keygen" && (
            <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1.5fr 1.5fr auto", gap: 10, alignItems: "flex-end" }}>
                <div className="form-field">
                  <label className="form-label">Algorithm</label>
                  <select
                    className="form-select mono"
                    value={keyAlgo}
                    onChange={(e) => setKeyAlgo(e.target.value as "ed25519" | "rsa2048" | "rsa4096")}
                  >
                    <option value="ed25519">Ed25519</option>
                    <option value="rsa2048">RSA 2048-bit</option>
                    <option value="rsa4096">RSA 4096-bit</option>
                  </select>
                </div>
                <div className="form-field">
                  <label className="form-label">Comment</label>
                  <input
                    className="form-input mono"
                    value={keyComment}
                    onChange={(e) => setKeyComment(e.target.value)}
                  />
                </div>
                <div className="form-field">
                  <label className="form-label">Passphrase (Optional)</label>
                  <input
                    type="password"
                    className="form-input mono"
                    value={keyPassphrase}
                    onChange={(e) => setKeyPassphrase(e.target.value)}
                  />
                </div>
                <button className="btn btn-primary" onClick={handleGenerateKey}>
                  Generate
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
                  <div style={{ display: "flex", gap: 8 }}>
                    <button
                      className="btn btn-secondary"
                      style={{ padding: "4px 10px", fontSize: 11 }}
                      onClick={() => {
                        navigator.clipboard?.writeText(generatedKey.public_key_openssh).catch(() => {});
                        onNotify("Public key copied");
                      }}
                    >
                      <Copy size={11} /> Copy Public Key
                    </button>
                    <button
                      className="btn btn-secondary"
                      style={{ padding: "4px 10px", fontSize: 11 }}
                      onClick={() => {
                        const pem = generatedKey.private_key_pem;
                        navigator.clipboard?.writeText(pem).catch(() => {});
                        onNotify("Private key PEM copied (auto-clears clipboard in 30s)");
                        window.setTimeout(() => {
                          navigator.clipboard
                            ?.readText()
                            .then((cur) => {
                              if (cur === pem) {
                                return navigator.clipboard.writeText("");
                              }
                            })
                            .catch(() => {});
                        }, 30_000);
                      }}
                    >
                      <Copy size={11} /> Copy Private PEM
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}

          {tab === "diff" && (
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <span style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                  Paste original and modified configurations to compute line-by-line diff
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
              {diffRows.length > 0 && (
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
                  {diffRows.map((row, i) => (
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
              )}
            </div>
          )}

          {tab === "packages" && (
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                Native OS package install commands resolved by RTermus for your operating system:
              </div>
              {packages.map((item) => {
                const fullCmd = `${item.install_cmd.program} ${item.install_cmd.args.join(" ")}`;
                return (
                  <div
                    key={item.entry.id}
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      padding: "10px 12px",
                      borderRadius: 6,
                      background: "var(--bg-terminal)",
                      border: "1px solid var(--border-subtle)",
                      gap: 10,
                    }}
                  >
                    <div>
                      <span className="mono" style={{ color: "var(--status-cyan)", fontWeight: 700, fontSize: 12 }}>
                        {item.entry.display_name}
                      </span>
                      <span style={{ marginLeft: 10, fontSize: 12, color: "var(--text-secondary)" }}>
                        {item.entry.description}
                      </span>
                      <div className="mono" style={{ fontSize: 10, color: "var(--text-muted)", marginTop: 3 }}>
                        $ {fullCmd}
                      </div>
                    </div>
                    <button
                      className="btn btn-secondary"
                      style={{ padding: "5px 10px", fontSize: 11, flexShrink: 0 }}
                      onClick={() => {
                        navigator.clipboard?.writeText(fullCmd).catch(() => {});
                        onNotify(`Copied install command: ${fullCmd}`);
                      }}
                    >
                      <Copy size={11} /> Copy Cmd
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
