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

export interface LocalDaemon {
  id: string;
  kind: "tftp" | "http" | "syslog" | "ftp";
  name: string;
  protocol: "UDP" | "TCP";
  port: number;
  rootDir: string;
  running: boolean;
  logs: string[];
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
