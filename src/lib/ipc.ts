import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type { TerminalTab } from "../types/rustterm";

const ANSI_RESET = "\x1b[0m";
const ANSI_CYAN = "\x1b[36m";
const ANSI_GREEN = "\x1b[1;32m";
const ANSI_RED = "\x1b[1;31m";
const ANSI_YELLOW = "\x1b[1;33m";

/**
 * Detects whether the frontend is running inside the native Tauri v2 desktop shell
 * vs. standalone browser preview (`npm run dev`).
 */
export function isTauriRuntime(): boolean {
  return (
    typeof window !== "undefined" &&
    ("__TAURI_INTERNALS__" in window || "__TAURI__" in window)
  );
}

// =========================================================================
// Typed Tauri v2 IPC Client (bridges to src-tauri/src/commands.rs)
// =========================================================================

export interface VaultStatusDto {
  initialized: boolean;
  unlocked: boolean;
  autolock_minutes: number;
}

export interface TerminalOutputEvent {
  tab_id: string;
  data: string;
  cwd: string | null;
}

export interface HostKeyPromptEvent {
  tab_id: string;
  jump_chain_hash: string;
  host_port: string;
  key_type: string;
  fingerprint: string;
}

export interface HostKeyMismatchEvent {
  tab_id: string;
  jump_chain_hash: string;
  host_port: string;
  expected: string;
  actual: string;
}

export interface SubnetCalcDto {
  cidr: string;
  network: string;
  subnet_mask: string;
  wildcard_mask: string;
  broadcast: string;
  first_usable: string;
  last_usable: string;
  usable_hosts: number;
}

export interface HostScanDto {
  ip: string;
  open_ports: number[];
  min_rtt_ms: number;
}

export interface DiffLineDto {
  kind: "equal" | "insert" | "delete";
  old_line: number | null;
  new_line: number | null;
  text: string;
}

export interface GeneratedKeyPairDto {
  algorithm: "ed25519" | "rsa2048" | "rsa4096";
  public_key_openssh: string;
  private_key_pem: string;
  fingerprint_sha256: string;
}

export interface X11EnvDto {
  available: boolean;
  display: string | null;
  provider_hint: string;
  extensions: string[];
}

export interface KnownHostDto {
  jump_chain_hash: string;
  host_port: string;
  key_type: string;
  fingerprint_sha256: string;
  trusted_at: string;
}

export interface FolderDto {
  id: string;
  parent_id: string | null;
  name: string;
  sort_order: number;
}

export interface SessionSummaryDto {
  id: string;
  folder_id: string | null;
  name: string;
  protocol: string;
  host: string | null;
  port: number | null;
  username: string | null;
  jump_host_id: string | null;
  auth_type: string;
  ssh_key_id: string | null;
  has_secret: boolean;
  legacy_compat: boolean;
  options_json: string;
}

export interface SerialPortInfoDto {
  name: string;
  description: string;
}

export const rusttermIpc = {
  // Vault
  vaultStatus: () => invoke<VaultStatusDto>("vault_status"),
  vaultInit: (masterPassword: string) =>
    invoke<boolean>("vault_init", { masterPassword }),
  vaultUnlock: (masterPassword: string) =>
    invoke<boolean>("vault_unlock", { masterPassword }),
  vaultLock: () => invoke<boolean>("vault_lock"),
  vaultRotatePassword: (newPassword: string) =>
    invoke<boolean>("vault_rotate_password", { newPassword }),
  setVaultTimeoutMinutes: (minutes: number) =>
    invoke<number>("set_vault_timeout_minutes", { minutes }),

  // Folders, Sessions & Known Hosts
  listFolders: () => invoke<FolderDto[]>("list_folders"),
  createFolder: (name: string, parentId?: string | null) =>
    invoke<FolderDto>("create_folder", { parentId: parentId ?? null, name }),
  listSessions: () => invoke<SessionSummaryDto[]>("list_sessions"),
  upsertSession: (input: {
    id?: string;
    folder_id?: string | null;
    name: string;
    protocol: string;
    host?: string;
    port?: number;
    username?: string;
    jump_host_id?: string | null;
    auth_type: string;
    ssh_key_id?: string | null;
    plaintext_secret?: string;
    clear_secret?: boolean;
    legacy_compat?: boolean;
    options_json?: string;
  }) => invoke<SessionSummaryDto>("upsert_session", { input }),
  deleteSession: (id: string) => invoke<void>("delete_session", { id }),
  listKnownHosts: () => invoke<KnownHostDto[]>("list_known_hosts"),
  removeKnownHost: (jumpChainHash: string, hostPort: string) =>
    invoke<boolean>("remove_known_host", { jumpChainHash, hostPort }),

  // Terminals
  openLocalTab: (opts: {
    tabId?: string;
    shell?: string;
    cols?: number;
    rows?: number;
    syntaxHighlight?: boolean;
    loggingEnabled?: boolean;
  }) =>
    invoke<string>("open_local_tab", {
      input: {
        tab_id: opts.tabId,
        shell: opts.shell,
        cols: opts.cols,
        rows: opts.rows,
        syntax_highlight: opts.syntaxHighlight,
        logging_enabled: opts.loggingEnabled,
      },
    }),
  openSshTab: (input: {
    tab_id?: string;
    host: string;
    port: number;
    username: string;
    password?: string;
    private_key_path?: string;
    private_key_passphrase?: string;
    use_agent?: boolean;
    saved_session_id?: string;
    cols?: number;
    rows?: number;
    legacy_compat?: boolean;
    syntax_highlight?: boolean;
    logging_enabled?: boolean;
  }) => invoke<string>("open_ssh_tab", { input }),
  respondHostKey: (tabId: string, trust: boolean) =>
    invoke<boolean>("respond_host_key", { tabId, trust }),
  listSerialPorts: () => invoke<SerialPortInfoDto[]>("list_serial_ports"),
  openSerialTab: (opts: {
    tabId?: string;
    config: {
      device: string;
      baud_rate: number;
      data_bits: number;
      parity: "none" | "odd" | "even";
      stop_bits: number;
      flow_control: "none" | "software" | "hardware";
    };
    syntaxHighlight?: boolean;
  }) => invoke<string>("open_serial_tab", opts),
  openTelnetTab: (opts: {
    tabId?: string;
    host: string;
    port: number;
    syntaxHighlight?: boolean;
  }) => invoke<string>("open_telnet_tab", opts),
  tabWrite: (tabId: string, data: string) =>
    invoke<void>("tab_write", { tabId, data }),
  tabBroadcast: (tabIds: string[], data: string) =>
    invoke<Array<[string, string | null]>>("tab_broadcast", { tabIds, data }),
  tabResize: (tabId: string, cols: number, rows: number) =>
    invoke<void>("tab_resize", { tabId, cols, rows }),
  tabClose: (tabId: string) => invoke<void>("tab_close", { tabId }),

  // SFTP & Tunnels
  sftpListDir: (tabId: string, path: string) =>
    invoke<Array<{ name: string; is_dir: boolean; size: number; permissions: string; mode: number }>>(
      "sftp_list_dir",
      { tabId, path }
    ),
  sftpReadText: (tabId: string, remotePath: string) =>
    invoke<string>("sftp_read_text", { tabId, remotePath }),
  sftpWriteText: (tabId: string, remotePath: string, content: string) =>
    invoke<void>("sftp_write_text", { tabId, remotePath, content }),
  sftpMkdir: (tabId: string, remotePath: string) =>
    invoke<void>("sftp_mkdir", { tabId, remotePath }),
  sftpRename: (tabId: string, oldPath: string, newPath: string) =>
    invoke<void>("sftp_rename", { tabId, oldPath, newPath }),
  sftpDeleteFile: (tabId: string, remotePath: string) =>
    invoke<void>("sftp_delete_file", { tabId, remotePath }),
  sftpDeleteDir: (tabId: string, remotePath: string) =>
    invoke<void>("sftp_delete_dir", { tabId, remotePath }),
  sftpChmod: (tabId: string, remotePath: string, mode: number) =>
    invoke<void>("sftp_chmod", { tabId, remotePath, mode }),
  startTunnel: (opts: {
    tunnelId: string;
    sshTabId: string;
    mode: string;
    localBind: string;
    remoteHost?: string;
    remotePort?: number;
  }) => invoke<string>("start_tunnel", opts),
  stopTunnel: (tunnelId: string) => invoke<boolean>("stop_tunnel", { tunnelId }),

  // Daemons, Tools & Customizer
  startDaemon: (kind: string, bind: string, rootDir?: string) =>
    invoke<string>("start_daemon", { kind, bind, rootDir }),
  stopDaemon: (kind: string) => invoke<boolean>("stop_daemon", { kind }),
  generateSshKey: (
    algorithm: "ed25519" | "rsa2048" | "rsa4096",
    comment: string,
    passphrase?: string
  ) => invoke<GeneratedKeyPairDto>("generate_ssh_key", { algorithm, comment, passphrase }),
  calculateSubnet: (cidr: string) => invoke<SubnetCalcDto>("calculate_subnet", { cidr }),
  scanSubnet: (cidr: string, ports: number[], timeoutMs?: number) =>
    invoke<HostScanDto[]>("scan_subnet", { cidr, ports, timeoutMs }),
  diffText: (oldText: string, newText: string) =>
    invoke<DiffLineDto[]>("diff_text_cmd", { oldText, newText }),
  detectX11: () => invoke<X11EnvDto>("detect_x11"),
  exportProfileBundle: (profileName: string, passphrase: string, stripSecrets: boolean) =>
    invoke<string>("export_profile_bundle", { profileName, passphrase, stripSecrets }),
  importProfileBundle: (bundleB64: string, passphrase: string) =>
    invoke<unknown>("import_profile_bundle", { bundleB64, passphrase }),

  // Event Subscriptions
  onTerminalOutput: (cb: (payload: TerminalOutputEvent) => void): Promise<UnlistenFn> =>
    listen<TerminalOutputEvent>("terminal:output", (e) => cb(e.payload)),
  onVaultLocked: (cb: () => void): Promise<UnlistenFn> =>
    listen("vault:locked", () => cb()),
  onHostKeyPrompt: (cb: (payload: HostKeyPromptEvent) => void): Promise<UnlistenFn> =>
    listen<HostKeyPromptEvent>("ssh:host_key_prompt", (e) => cb(e.payload)),
  onHostKeyMismatch: (cb: (payload: HostKeyMismatchEvent) => void): Promise<UnlistenFn> =>
    listen<HostKeyMismatchEvent>("ssh:host_key_mismatch", (e) => cb(e.payload)),
};

// =========================================================================
// Browser Preview Fallback Helpers (mirrors rustterm-core highlighter)
// =========================================================================

/**
 * Mirrors rustterm-core highlighter (FR-107):
 * highlights IPv4 addresses, UP/FULL/successful, DOWN/ERROR, and WARN keywords.
 */
export function applySyntaxHighlight(line: string, enabled: boolean): string {
  if (!enabled) return line;
  return line
    .replace(/\b(\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?(?::\d{1,5})?)\b/g, `${ANSI_CYAN}$1${ANSI_RESET}`)
    .replace(/\b(administratively down|down|ERROR|FAIL|FAILED|MISMATCH)\b/gi, `${ANSI_RED}$1${ANSI_RESET}`)
    .replace(/\b(FULL\/DR|FULL\/BDR|trunking|active \(running\)|successful|up|OK)\b/g, `${ANSI_GREEN}$1${ANSI_RESET}`)
    .replace(/\b(%SYS-\d-WARN|WARN|WARNING)\b/g, `${ANSI_YELLOW}$1${ANSI_RESET}`);
}

export interface ShellExecutionResult {
  lines: string[];
  newCwd?: string;
  clear?: boolean;
}

export function executeMockCommand(tab: TerminalTab, rawCmd: string): ShellExecutionResult {
  const cmd = rawCmd.trim();
  if (!cmd) return { lines: [] };
  if (cmd === "clear" || cmd === "cls") return { lines: [], clear: true };

  if (cmd === "help") {
    return {
      lines: [
        "RustTerm Interactive Preview Commands:",
        "  Cisco IOS : show ip interface brief | show ip ospf neighbor | show interfaces trunk | show etherchannel summary",
        "  Linux     : sudo nginx -t | systemctl status nginx | cd /home/ubuntu | cd /etc/nginx/sites-enabled | ls | uname -a",
        "  General   : clear | help",
      ],
    };
  }

  if (cmd.startsWith("cd ")) {
    const target = cmd.slice(3).trim();
    const resolved =
      target === ".."
        ? "/etc/nginx"
        : target.startsWith("/")
          ? target
          : `${tab.cwd.replace(/\/$/, "")}/${target}`;
    return {
      lines: [`Changed directory to ${resolved}`],
      newCwd: resolved,
    };
  }

  if (cmd === "show ip interface brief" || cmd === "sh ip int br") {
    return {
      lines: [
        "Interface              IP-Address      OK? Method Status                Protocol",
        "GigabitEthernet0/0     10.0.0.1        YES NVRAM  up                    up",
        "GigabitEthernet0/1     192.168.10.1    YES manual up                    up",
        "GigabitEthernet0/2     unassigned      YES unset  administratively down down",
        "Vlan10                 192.168.10.254  YES manual up                    up",
      ],
    };
  }

  if (cmd === "show ip ospf neighbor") {
    return {
      lines: [
        "Neighbor ID     Pri   State           Dead Time   Address         Interface",
        "2.2.2.2           1   FULL/DR         00:00:34    10.0.0.2        GigabitEthernet0/0",
        "3.3.3.3           1   FULL/BDR        00:00:37    10.0.0.3        GigabitEthernet0/0",
        "%SYS-4-WARN: Native VLAN mismatch discovered on GigabitEthernet0/3 (99), with SW-Dist-02 (1).",
      ],
    };
  }

  if (cmd === "show interfaces trunk") {
    return {
      lines: [
        "Port      Mode  Encapsulation  Status    Native vlan",
        "Gi0/1     on    802.1q         trunking  99",
        "Gi0/2     on    802.1q         trunking  99",
      ],
    };
  }

  if (cmd === "show etherchannel summary") {
    return {
      lines: [
        "Group  Port-channel  Protocol  Ports",
        "------+-------------+---------+-------------------",
        "1      Po1(SU)       LACP      Gi0/1(P) Gi0/2(P)",
      ],
    };
  }

  if (cmd === "sudo nginx -t" || cmd === "nginx -t") {
    return {
      lines: [
        "nginx: the configuration file /etc/nginx/nginx.conf syntax is OK",
        "nginx: configuration file /etc/nginx/nginx.conf test is successful",
      ],
    };
  }

  if (cmd === "systemctl status nginx") {
    return {
      lines: [
        "● nginx.service - A high performance web server and a reverse proxy server",
        "   Active: active (running) since Fri 2026-12-04 08:12:44 WIB",
        "   Listen: 172.16.10.5:443 (TLSv1.3)",
      ],
    };
  }

  if (cmd === "ls" || cmd === "ls -la") {
    return {
      lines: [
        "drwxr-xr-x  conf.d",
        "-rw-r--r--  4.2K  nginx.conf",
        "-rw-r--r--  1.8K  api-gateway.conf",
        "-rw-r--r--  912B  ssl-params.conf",
      ],
    };
  }

  if (cmd === "uname -a") {
    return {
      lines: ["Linux prod-api-01 6.8.0-45-generic #45-Ubuntu SMP x86_64 GNU/Linux"],
    };
  }

  return {
    lines: [`[${tab.title}] Executed: ${cmd} (type 'help' for Cisco/Linux demo commands)`],
  };
}

export function getPrompt(tab: TerminalTab): string {
  if (tab.profile === "cisco") {
    return `\x1b[1;38;5;208m${tab.title.replace(/\s*\(.*\)$/, "")}#\x1b[0m `;
  }
  if (tab.profile === "linux") {
    return `\x1b[1;32mubuntu@${tab.title.replace(/\s*\(.*\)$/, "")}\x1b[0m:\x1b[1;36m${tab.cwd}\x1b[0m$ `;
  }
  return `\x1b[1;36mrustterm\x1b[0m:\x1b[1;33m~/workspace\x1b[0m% `;
}
