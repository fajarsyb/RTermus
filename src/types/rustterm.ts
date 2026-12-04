export type Protocol = "ssh" | "local" | "serial" | "telnet";
export type AuthType = "none" | "password" | "private_key" | "agent";
export type SidebarMode = "sessions" | "sftp" | "tunnels" | "macros" | "servers" | "tools";
export type SplitMode = "1" | "2v" | "2h" | "4";
export type ConnectionStatus = "connecting" | "connected" | "disconnected";

export interface Folder {
  id: string;
  name: string;
  collapsed?: boolean;
}

export interface SessionConfig {
  id: string;
  folderId: string;
  name: string;
  protocol: Protocol;
  host?: string;
  port?: number;
  username?: string;
  jumpHost?: string;
  authType: AuthType;
  keyPath?: string;
  serialDevice?: string;
  baudRate?: number;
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
  latencyMs: number;
  cpuPct: number;
  ramUsedGb: number;
  ramTotalGb: number;
  netDownMbps: number;
  netUpKbps: number;
}

export interface SftpEntry {
  name: string;
  type: "dir" | "file";
  size: string;
  perms: string;
  content?: string;
}

export interface TunnelRule {
  id: string;
  name: string;
  mode: "L" | "R" | "D";
  localBind: string;
  remoteTarget: string;
  sshServer: string;
  active: boolean;
}

export interface CommandSnippet {
  id: string;
  name: string;
  category: "Cisco IOS" | "Linux" | "Network Debug";
  command: string;
}

export interface LocalDaemon {
  id: string;
  name: "TFTP Server" | "HTTP Server" | "Syslog Receiver" | "FTP / SFTP Server";
  protocol: "UDP" | "TCP";
  port: number;
  rootDir: string;
  running: boolean;
  logs: string[];
}

export type HostKeyModalState =
  | null
  | {
      kind: "tofu";
      tabId?: string;
      session?: SessionConfig;
      hostPort: string;
      keyType: string;
      fingerprint: string;
    }
  | {
      kind: "mitm";
      tabId?: string;
      hostPort: string;
      expected: string;
      actual: string;
    };
