import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  ExportFileResult,
  ImportSummary,
  LocalEntry,
  MacroDefinition,
  MacroProgressEvent,
  MacroTabResult,
} from "../types/rustterm";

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
  challenge_id: string;
  tab_id: string;
  jump_chain_hash: string;
  host_port: string;
  key_type: string;
  fingerprint: string;
}

export interface AppSettingsDto {
  strict_tofu: boolean;
  vault_autolock_minutes: number;
  font_size: number;
  scrollback_lines: number;
  copy_on_select: boolean;
}

export interface DaemonStartDto {
  bind_addr: string;
  username: string | null;
  one_time_password: string | null;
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

export interface DefaultLocalDirsDto {
  home_dir: string;
  downloads_dir: string;
}

export interface TransferResultDto {
  transfer_id: string;
  remote_path: string;
  local_path: string | null;
  bytes_transferred: number;
}

export interface TransferProgressEvent {
  transfer_id: string;
  tab_id: string;
  protocol: "sftp" | "ftp";
  direction: "upload" | "download";
  filename: string;
  bytes_transferred: number;
  total_bytes: number;
  done: boolean;
  cancelled: boolean;
  error: string | null;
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

export interface RemoteStatusEvent {
  tab_id: string;
  message: string;
}

export interface RemoteCertPromptEvent {
  tab_id: string;
  host_port: string;
  fingerprint: string;
  sha256_hex: string;
}

export interface RemoteCertMismatchEvent {
  tab_id: string;
  host_port: string;
  expected: string;
  actual: string;
  actual_sha256_hex: string;
}

export interface RemoteDimensionsEvent {
  tab_id: string;
  width: number;
  height: number;
}

export interface RemoteFrameEvent {
  tab_id: string;
  x: number;
  y: number;
  width: number;
  height: number;
  rgba_b64: string;
}

export interface RemoteFrameCopyEvent {
  tab_id: string;
  src_x: number;
  src_y: number;
  dst_x: number;
  dst_y: number;
  width: number;
  height: number;
}

export interface RemoteClipboardEvent {
  tab_id: string;
  source_label: string;
  text: string;
  forwarded_tabs: string[];
}

export interface RemoteDisconnectedEvent {
  tab_id: string;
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
  getAppSettings: () => invoke<AppSettingsDto>("get_app_settings"),
  saveAppSettings: (settings: AppSettingsDto) =>
    invoke<AppSettingsDto>("save_app_settings", { settings }),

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
  respondHostKey: (challengeId: string, tabId: string, trust: boolean) =>
    invoke<boolean>("respond_host_key", { challengeId, tabId, trust }),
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

  // Local Filesystem & File Transfer Cancellation
  localDefaultDirs: () => invoke<DefaultLocalDirsDto>("local_default_dirs"),
  localListDir: (path: string) => invoke<LocalEntry[]>("local_list_dir", { path }),
  cancelFileTransfer: (transferId: string) =>
    invoke<boolean>("cancel_file_transfer", { transferId }),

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
  sftpDeleteDirRecursive: (tabId: string, remotePath: string) =>
    invoke<void>("sftp_delete_dir_recursive", { tabId, remotePath }),
  sftpChmod: (tabId: string, remotePath: string, mode: number) =>
    invoke<void>("sftp_chmod", { tabId, remotePath, mode }),
  sftpUploadFile: (
    tabId: string,
    localPath: string,
    remotePath: string,
    transferId?: string
  ) =>
    invoke<TransferResultDto>("sftp_upload_file", {
      tabId,
      localPath,
      remotePath,
      transferId: transferId ?? null,
    }),
  sftpDownloadFile: (
    tabId: string,
    remotePath: string,
    localDir?: string,
    transferId?: string
  ) =>
    invoke<TransferResultDto>("sftp_download_file", {
      tabId,
      remotePath,
      localDir: localDir ?? null,
      transferId: transferId ?? null,
    }),
  sftpUploadBytes: (tabId: string, remotePath: string, dataB64: string) =>
    invoke<number>("sftp_upload_bytes", { tabId, remotePath, dataB64 }),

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
  ftpDeleteDirRecursive: (tabId: string, remotePath: string) =>
    invoke<void>("ftp_delete_dir_recursive", { tabId, remotePath }),
  ftpChmod: (tabId: string, remotePath: string, mode: number) =>
    invoke<void>("ftp_chmod", { tabId, remotePath, mode }),
  ftpUploadFile: (
    tabId: string,
    localPath: string,
    remotePath: string,
    transferId?: string
  ) =>
    invoke<TransferResultDto>("ftp_upload_file", {
      tabId,
      localPath,
      remotePath,
      transferId: transferId ?? null,
    }),
  ftpDownloadFile: (
    tabId: string,
    remotePath: string,
    localDir?: string,
    transferId?: string
  ) =>
    invoke<TransferResultDto>("ftp_download_file", {
      tabId,
      remotePath,
      localDir: localDir ?? null,
      transferId: transferId ?? null,
    }),
  ftpUploadBytes: (tabId: string, remotePath: string, dataB64: string) =>
    invoke<number>("ftp_upload_bytes", { tabId, remotePath, dataB64 }),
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
  listMacros: () => invoke<MacroDefinition[]>("list_macros"),
  upsertMacro: (macroDef: MacroDefinition) =>
    invoke<void>("upsert_macro", { macroDef }),
  deleteMacro: (id: string) => invoke<void>("delete_macro", { id }),
  runMacroOnTabs: (opts: {
    runId?: string;
    macroId: string;
    tabIds: string[];
    vars?: Record<string, string>;
    perTabVars?: Record<string, Record<string, string>>;
  }) =>
    invoke<MacroTabResult[]>("run_macro_on_tabs", {
      runId: opts.runId ?? null,
      macroId: opts.macroId,
      tabIds: opts.tabIds,
      vars: opts.vars ?? {},
      perTabVars: opts.perTabVars ?? null,
    }),
  cancelMacroRun: (runId: string) => invoke<boolean>("cancel_macro_run", { runId }),

  // Daemons, Tools, Packages & Customizer
  startDaemon: (
    kind: string,
    bind: string,
    rootDir?: string,
    username?: string,
    password?: string
  ) =>
    invoke<DaemonStartDto>("start_daemon", {
      kind,
      bind,
      rootDir,
      username: username ?? null,
      password: password ?? null,
    }),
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

  // Embedded RDP & VNC Interactive Viewer + Cross-Remote Clipboard Bridge
  openRdpViewer: (input: {
    tab_id?: string;
    host: string;
    port: number;
    username: string;
    password?: string;
    domain?: string;
    width?: number;
    height?: number;
    saved_session_id?: string;
    source_label?: string;
    auto_sync_clipboard?: boolean;
    trust_cert_sha256?: string;
  }) => invoke<string>("open_rdp_viewer", { input }),
  openVncViewer: (input: {
    tab_id?: string;
    host: string;
    port: number;
    password?: string;
    saved_session_id?: string;
    source_label?: string;
    auto_sync_clipboard?: boolean;
  }) => invoke<string>("open_vnc_viewer", { input }),
  remoteViewerMouse: (opts: {
    tabId: string;
    kind: "move" | "down" | "up" | "scroll";
    x: number;
    y: number;
    button?: "left" | "middle" | "right";
    deltaX?: number;
    deltaY?: number;
  }) =>
    invoke<void>("remote_viewer_mouse", {
      tabId: opts.tabId,
      kind: opts.kind,
      x: Math.max(0, Math.round(opts.x)),
      y: Math.max(0, Math.round(opts.y)),
      button: opts.button ?? null,
      deltaX: opts.deltaX != null ? Math.round(opts.deltaX) : null,
      deltaY: opts.deltaY != null ? Math.round(opts.deltaY) : null,
    }),
  remoteViewerKey: (tabId: string, code: string, key: string, pressed: boolean) =>
    invoke<void>("remote_viewer_key", { tabId, code, key, pressed }),
  remoteViewerSpecialKey: (tabId: string, combo: string) =>
    invoke<void>("remote_viewer_special_key", { tabId, combo }),
  remoteViewerTypeText: (tabId: string, text: string) =>
    invoke<void>("remote_viewer_type_text", { tabId, text }),
  remoteViewerReleaseModifiers: (tabId: string) =>
    invoke<void>("remote_viewer_release_modifiers", { tabId }),
  remoteViewerClipboardPush: (opts: {
    tabId?: string;
    text: string;
    broadcastAll: boolean;
  }) =>
    invoke<string[]>("remote_viewer_clipboard_push", {
      tabId: opts.tabId ?? null,
      text: opts.text,
      broadcastAll: opts.broadcastAll,
    }),
  remoteViewerSetAutoSync: (tabId: string, enabled: boolean) =>
    invoke<boolean>("remote_viewer_set_auto_sync", { tabId, enabled }),
  remoteViewerDisconnect: (tabId: string) =>
    invoke<void>("remote_viewer_disconnect", { tabId }),
  listPackages: () => invoke<PackageCatalogItemDto[]>("list_packages"),
  exportProfileBundle: (profileName: string, passphrase: string, stripSecrets: boolean) =>
    invoke<string>("export_profile_bundle", { profileName, passphrase, stripSecrets }),
  exportProfileToFile: (opts: {
    profileName: string;
    format: "enc" | "json";
    passphrase?: string;
    stripSecrets: boolean;
    destinationDir?: string;
  }) =>
    invoke<ExportFileResult>("export_profile_to_file", {
      profileName: opts.profileName,
      format: opts.format,
      passphrase: opts.passphrase ?? null,
      stripSecrets: opts.stripSecrets,
      destinationDir: opts.destinationDir ?? null,
    }),
  importProfileFromContent: (opts: {
    format: "auto" | "enc" | "json";
    content: string;
    passphrase?: string;
  }) =>
    invoke<ImportSummary>("import_profile_from_content", {
      format: opts.format,
      content: opts.content,
      passphrase: opts.passphrase ?? null,
    }),
  importProfileBundle: (bundleB64: string, passphrase: string) =>
    invoke<ImportSummary>("import_profile_bundle", { bundleB64, passphrase }),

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
  onRemoteStatus: (cb: (payload: RemoteStatusEvent) => void): Promise<UnlistenFn> =>
    listen<RemoteStatusEvent>("remote:status", (e) => cb(e.payload)),
  onRemoteCertPrompt: (cb: (payload: RemoteCertPromptEvent) => void): Promise<UnlistenFn> =>
    listen<RemoteCertPromptEvent>("remote:cert_prompt", (e) => cb(e.payload)),
  onRemoteCertMismatch: (cb: (payload: RemoteCertMismatchEvent) => void): Promise<UnlistenFn> =>
    listen<RemoteCertMismatchEvent>("remote:cert_mismatch", (e) => cb(e.payload)),
  onRemoteConnected: (cb: (payload: RemoteDimensionsEvent) => void): Promise<UnlistenFn> =>
    listen<RemoteDimensionsEvent>("remote:connected", (e) => cb(e.payload)),
  onRemoteResized: (cb: (payload: RemoteDimensionsEvent) => void): Promise<UnlistenFn> =>
    listen<RemoteDimensionsEvent>("remote:resized", (e) => cb(e.payload)),
  onRemoteFrame: (cb: (payload: RemoteFrameEvent) => void): Promise<UnlistenFn> =>
    listen<RemoteFrameEvent>("remote:frame", (e) => cb(e.payload)),
  onRemoteFrameCopy: (cb: (payload: RemoteFrameCopyEvent) => void): Promise<UnlistenFn> =>
    listen<RemoteFrameCopyEvent>("remote:frame_copy", (e) => cb(e.payload)),
  onMacroProgress: (cb: (payload: MacroProgressEvent) => void): Promise<UnlistenFn> =>
    listen<MacroProgressEvent>("macro:progress", (e) => cb(e.payload)),
  onRemoteClipboard: (cb: (payload: RemoteClipboardEvent) => void): Promise<UnlistenFn> =>
    listen<RemoteClipboardEvent>("remote:clipboard", (e) => cb(e.payload)),
  onRemoteError: (cb: (payload: RemoteStatusEvent) => void): Promise<UnlistenFn> =>
    listen<RemoteStatusEvent>("remote:error", (e) => cb(e.payload)),
  onRemoteDisconnected: (cb: (payload: RemoteDisconnectedEvent) => void): Promise<UnlistenFn> =>
    listen<RemoteDisconnectedEvent>("remote:disconnected", (e) => cb(e.payload)),
  onTransferProgress: (
    cb: (payload: TransferProgressEvent) => void
  ): Promise<UnlistenFn> =>
    listen<TransferProgressEvent>("transfer:progress", (e) => cb(e.payload)),
};

/**
 * Singleton event multiplexers for `terminal:output` and `terminal:closed` so N open terminal tabs
 * share ONE Tauri IPC listener and dispatch in O(1) by `tab_id` instead of O(N) fan-out.
 */
function createTabEventMultiplexer<T extends { tab_id: string }>(eventName: string) {
  const listeners = new Map<string, Set<(payload: T) => void>>();
  let unlistenPromise: Promise<UnlistenFn> | null = null;
  let activeUnlisten: UnlistenFn | null = null;
  let generation = 0;

  const ensureListening = (): Promise<void> => {
    if (unlistenPromise) return unlistenPromise.then(() => undefined);
    const myGen = ++generation;
    unlistenPromise = listen<T>(eventName, (ev) => {
      const subs = listeners.get(ev.payload.tab_id);
      if (!subs) return;
      for (const cb of subs) cb(ev.payload);
    }).then((unlisten) => {
      if (myGen !== generation || listeners.size === 0) {
        unlisten();
      } else {
        activeUnlisten = unlisten;
      }
      return unlisten;
    });
    return unlistenPromise.then(() => undefined);
  };

  return {
    subscribe: async (tabId: string, cb: (payload: T) => void): Promise<() => void> => {
      let bucket = listeners.get(tabId);
      if (!bucket) {
        bucket = new Set();
        listeners.set(tabId, bucket);
      }
      bucket.add(cb);
      await ensureListening();
      return () => {
        const cur = listeners.get(tabId);
        if (cur) {
          cur.delete(cb);
          if (cur.size === 0) listeners.delete(tabId);
        }
        if (listeners.size === 0) {
          generation += 1;
          if (activeUnlisten) {
            activeUnlisten();
            activeUnlisten = null;
          }
          unlistenPromise = null;
        }
      };
    },
  };
}

const terminalOutputMux = createTabEventMultiplexer<TerminalOutputEvent>("terminal:output");
const terminalClosedMux = createTabEventMultiplexer<TerminalClosedEvent>("terminal:closed");

export const subscribeTerminalOutput = terminalOutputMux.subscribe;
export const subscribeTerminalClosed = terminalClosedMux.subscribe;
