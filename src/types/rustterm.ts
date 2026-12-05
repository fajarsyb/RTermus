export type Protocol =
  | "ssh"
  | "sftp"
  | "ftp"
  | "telnet"
  | "rsh"
  | "serial"
  | "local"
  | "rdp"
  | "vnc"
  | "xdmcp";
export type AuthType = "none" | "password" | "private_key" | "agent";
export type SidebarMode = "sessions" | "sftp" | "tunnels" | "macros" | "servers" | "tools";
export type SplitMode = "1" | "2v" | "2h" | "4";
export type ConnectionStatus = "connecting" | "connected" | "disconnected";
export type XdmcpMode = "query" | "indirect" | "broadcast";

export interface Folder {
  id: string;
  name: string;
  collapsed?: boolean;
}

export interface SessionConfig {
  id: string;
  folderId: string | null;
  name: string;
  protocol: Protocol;
  host?: string;
  port?: number;
  username?: string;
  jumpHostId?: string | null;
  authType: AuthType;
  keyPath?: string;
  /** Transient in-memory password passed only during session creation / immediate connect. */
  password?: string;
  hasSecret?: boolean;
  legacyCompat?: boolean;
  serialDevice?: string;
  baudRate?: number;
  remotePath?: string;
  rshLocalUser?: string;
  rshCommand?: string;
  rdpDomain?: string;
  rdpResolution?: string;
  rdpFullscreen?: boolean;
  vncViewOnly?: boolean;
  clipboardSync?: boolean;
  xdmcpMode?: XdmcpMode;
  xdmcpDisplay?: string;
  xdmcpResolution?: string;
  profile: "cisco" | "linux" | "local";
  syntaxHighlight: boolean;
  loggingEnabled: boolean;
}

export interface TerminalTab {
  id: string;
  sessionId: string;
  title: string;
  protocol: Protocol;
  profile: "cisco" | "linux" | "local";
  hostLabel: string;
  status: ConnectionStatus;
  cwd: string;
  logFile: string;
  sessionConfig?: SessionConfig;
}

export interface SftpEntry {
  name: string;
  type: "dir" | "file";
  size: string;
  perms: string;
  mode?: number;
  content?: string;
}

export interface LocalEntry {
  name: string;
  path: string;
  is_dir: boolean;
  size: number;
}

export interface TransferItem {
  transferId: string;
  tabId: string;
  protocol: "sftp" | "ftp";
  direction: "upload" | "download";
  filename: string;
  bytesTransferred: number;
  totalBytes: number;
  status: "active" | "completed" | "cancelled" | "error";
  error?: string;
}

export interface TunnelRule {
  id: string;
  name: string;
  mode: "L" | "R" | "D";
  localBind: string;
  remoteTarget: string;
  sessionId?: string | null;
  active: boolean;
}

export interface CommandSnippet {
  id: string;
  name: string;
  category: string;
  command: string;
}

export type MacroStep =
  | { type: "send"; payload: string }
  | { type: "wait_for"; pattern: string; timeout_ms: number }
  | { type: "delay"; ms: number };

export interface MacroDefinition {
  id: string;
  name: string;
  category: string;
  hotkey: string | null;
  inter_step_delay_ms: number;
  steps: MacroStep[];
}

export interface MacroProgressEvent {
  run_id: string;
  macro_id: string;
  tab_id: string;
  step_index: number;
  total_steps: number;
  step_kind: string;
  status: "running" | "done" | "error" | "cancelled";
  detail: string;
}

export interface MacroTabResult {
  tab_id: string;
  status: "done" | "error" | "cancelled";
  error: string | null;
  steps_completed: number;
}

export interface ExportFileResult {
  file_path: string;
  bytes_written: number;
  format: "enc" | "json";
  folders_count: number;
  sessions_count: number;
  tunnels_count: number;
  snippets_count: number;
  macros_count: number;
  included_secrets: boolean;
}

export interface ImportSummary {
  profile_name: string;
  schema_version: number;
  folders_imported: number;
  sessions_imported: number;
  ssh_keys_imported: number;
  tunnels_imported: number;
  snippets_imported: number;
  macros_imported: number;
  included_secrets: boolean;
}

export interface AppSettings {
  strict_tofu: boolean;
  vault_autolock_minutes: number;
  font_size: number;
  scrollback_lines: number;
  copy_on_select: boolean;
}

export interface LocalDaemon {
  id: string;
  kind: "tftp" | "http" | "syslog" | "ftp";
  name: string;
  protocol: "UDP" | "TCP";
  port: number;
  rootDir: string;
  running: boolean;
  logs: string[];
  ftpCredentials?: { username: string; password: string } | null;
}

export interface ClipboardHistoryItem {
  id: string;
  text: string;
  source: string;
  timestamp: number;
}

export type HostKeyModalState =
  | null
  | {
      kind: "tofu";
      challengeId: string;
      tabId: string;
      hostPort: string;
      keyType: string;
      fingerprint: string;
    }
  | {
      kind: "mitm";
      tabId: string;
      hostPort: string;
      expected: string;
      actual: string;
    };
