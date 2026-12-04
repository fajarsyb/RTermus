import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

/**
 * Detects whether the frontend is running inside the native Tauri v2 desktop shell.
 */
export function isTauriRuntime(): boolean {
  return (
    typeof window !== "undefined" &&
    ("__TAURI_INTERNALS__" in window || "__TAURI__" in window)
  );
}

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

export interface TerminalClosedEvent {
  tab_id: string;
  reason: string;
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

export interface DaemonLogEventDto {
  daemon: string;
  severity: string;
  message: string;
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

export interface OpenFileTabResponseDto {
  tab_id: string;
  initial_path: string;
}

export interface FtpRawReplyDto {
  code: number;
  message: string;
}

export interface RemoteProbeResultDto {
  protocol: string;
  reachable: boolean;
  rtt_ms: number;
  summary: string;
  details: string[];
}

export interface LaunchRemoteDesktopResultDto {
  command_preview: string;
  launched: boolean;
  message: string;
}

export interface RemoteClientStatusDto {
  protocol: string;
  installed: boolean;
  client_name: string;
  install_hint: string;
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

export interface StoredTunnelDto {
  id: string;
  name: string;
  mode: string;
  local_bind: string;
  remote_target: string;
  session_id: string | null;
}

export interface StoredSnippetDto {
  id: string;
  name: string;
  category: string;
  command: string;
}

export interface SerialPortInfoDto {
  name: string;
  description: string;
}

export interface PackageCatalogItemDto {
  entry: {
    id: string;
    display_name: string;
    description: string;
    brew_pkg: string;
    winget_id: string;
    apt_pkg: string;
    check_binary: string;
  };
  install_cmd: {
    program: string;
    args: string[];
  };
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
  deleteFolder: (id: string) => invoke<void>("delete_folder", { id }),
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
  cloneSession: (id: string, newName?: string) =>
    invoke<SessionSummaryDto>("clone_session", { id, newName: newName ?? null }),
  moveSessionToFolder: (id: string, folderId: string | null) =>
    invoke<SessionSummaryDto>("move_session_to_folder", { id, folderId }),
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
  openSftpTab: (input: {
    tab_id?: string;
    host: string;
    port: number;
    username: string;
    password?: string;
    private_key_path?: string;
    private_key_passphrase?: string;
    use_agent?: boolean;
    saved_session_id?: string;
    legacy_compat?: boolean;
  }) => invoke<OpenFileTabResponseDto>("open_sftp_tab", { input }),
  openFtpTab: (input: {
    tab_id?: string;
    host: string;
    port: number;
    username?: string;
    password?: string;
    saved_session_id?: string;
  }) => invoke<OpenFileTabResponseDto>("open_ftp_tab", { input }),
  openRshTab: (input: {
    tab_id?: string;
    host: string;
    port: number;
    local_user?: string;
    remote_user: string;
    command?: string;
    syntax_highlight?: boolean;
    logging_enabled?: boolean;
  }) => invoke<string>("open_rsh_tab", { input }),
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
    loggingEnabled?: boolean;
  }) => invoke<string>("open_telnet_tab", opts),
  tabWrite: (tabId: string, data: string) =>
    invoke<void>("tab_write", { tabId, data }),
  tabBroadcast: (tabIds: string[], data: string) =>
    invoke<Array<[string, string | null]>>("tab_broadcast", { tabIds, data }),
  tabResize: (tabId: string, cols: number, rows: number) =>
    invoke<void>("tab_resize", { tabId, cols, rows }),
  tabClose: (tabId: string) => invoke<void>("tab_close", { tabId }),

  // SFTP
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

  // FTP Client
  ftpListDir: (tabId: string, path: string) =>
    invoke<Array<{ name: string; is_dir: boolean; size: number; permissions: string; mode: number }>>(
      "ftp_list_dir",
      { tabId, path }
    ),
  ftpReadText: (tabId: string, remotePath: string) =>
    invoke<string>("ftp_read_text", { tabId, remotePath }),
  ftpWriteText: (tabId: string, remotePath: string, content: string) =>
    invoke<void>("ftp_write_text", { tabId, remotePath, content }),
  ftpMkdir: (tabId: string, remotePath: string) =>
    invoke<void>("ftp_mkdir", { tabId, remotePath }),
  ftpRename: (tabId: string, oldPath: string, newPath: string) =>
    invoke<void>("ftp_rename", { tabId, oldPath, newPath }),
  ftpDeleteFile: (tabId: string, remotePath: string) =>
    invoke<void>("ftp_delete_file", { tabId, remotePath }),
  ftpDeleteDir: (tabId: string, remotePath: string) =>
    invoke<void>("ftp_delete_dir", { tabId, remotePath }),
  ftpRawCommand: (tabId: string, command: string) =>
    invoke<FtpRawReplyDto>("ftp_raw_command", { tabId, command }),

  // Tunnels & Snippets
  listTunnels: () => invoke<StoredTunnelDto[]>("list_tunnels"),
  upsertTunnel: (tunnel: StoredTunnelDto) => invoke<void>("upsert_tunnel", { tunnel }),
  deleteTunnel: (id: string) => invoke<void>("delete_tunnel", { id }),
  startTunnel: (opts: {
    tunnelId: string;
    sshTabId: string;
    mode: string;
    localBind: string;
    remoteHost?: string;
    remotePort?: number;
  }) => invoke<string>("start_tunnel", opts),
  stopTunnel: (tunnelId: string) => invoke<boolean>("stop_tunnel", { tunnelId }),
  listSnippets: () => invoke<StoredSnippetDto[]>("list_snippets"),
  upsertSnippet: (snippet: StoredSnippetDto) => invoke<void>("upsert_snippet", { snippet }),
  deleteSnippet: (id: string) => invoke<void>("delete_snippet", { id }),

  // Daemons, Tools, Packages & Customizer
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
  detectRemoteClient: (protocol: "rdp" | "vnc" | "xdmcp") =>
    invoke<RemoteClientStatusDto>("detect_remote_client_cmd", { protocol }),
  probeRemoteDesktop: (opts: {
    protocol: "rdp" | "vnc" | "xdmcp";
    host?: string;
    port: number;
    xdmcpMode?: "query" | "indirect" | "broadcast";
    timeoutMs?: number;
  }) =>
    invoke<RemoteProbeResultDto>("probe_remote_desktop", {
      protocol: opts.protocol,
      host: opts.host ?? null,
      port: opts.port,
      xdmcpMode: opts.xdmcpMode ?? null,
      timeoutMs: opts.timeoutMs ?? 3000,
    }),
  launchRemoteDesktop: (input: {
    protocol: "rdp" | "vnc" | "xdmcp";
    host?: string;
    port: number;
    username?: string;
    domain?: string;
    resolution?: string;
    fullscreen?: boolean;
    view_only?: boolean;
    xdmcp_mode?: "query" | "indirect" | "broadcast";
    xdmcp_display?: string;
    dry_run?: boolean;
  }) => invoke<LaunchRemoteDesktopResultDto>("launch_remote_desktop", { input }),
  listPackages: () => invoke<PackageCatalogItemDto[]>("list_packages"),
  exportProfileBundle: (profileName: string, passphrase: string, stripSecrets: boolean) =>
    invoke<string>("export_profile_bundle", { profileName, passphrase, stripSecrets }),
  importProfileBundle: (bundleB64: string, passphrase: string) =>
    invoke<unknown>("import_profile_bundle", { bundleB64, passphrase }),

  // Event Subscriptions
  onTerminalOutput: (cb: (payload: TerminalOutputEvent) => void): Promise<UnlistenFn> =>
    listen<TerminalOutputEvent>("terminal:output", (e) => cb(e.payload)),
  onTerminalClosed: (cb: (payload: TerminalClosedEvent) => void): Promise<UnlistenFn> =>
    listen<TerminalClosedEvent>("terminal:closed", (e) => cb(e.payload)),
  onVaultLocked: (cb: () => void): Promise<UnlistenFn> =>
    listen("vault:locked", () => cb()),
  onHostKeyPrompt: (cb: (payload: HostKeyPromptEvent) => void): Promise<UnlistenFn> =>
    listen<HostKeyPromptEvent>("ssh:host_key_prompt", (e) => cb(e.payload)),
  onHostKeyMismatch: (cb: (payload: HostKeyMismatchEvent) => void): Promise<UnlistenFn> =>
    listen<HostKeyMismatchEvent>("ssh:host_key_mismatch", (e) => cb(e.payload)),
  onDaemonLog: (cb: (payload: DaemonLogEventDto) => void): Promise<UnlistenFn> =>
    listen<DaemonLogEventDto>("daemon:log", (e) => cb(e.payload)),
};
