import type { TerminalTab } from "../types/rustterm";

const ANSI_RESET = "\x1b[0m";
const ANSI_CYAN = "\x1b[36m";
const ANSI_GREEN = "\x1b[1;32m";
const ANSI_RED = "\x1b[1;31m";
const ANSI_YELLOW = "\x1b[1;33m";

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

/**
 * Interactive local/remote shell simulator for frontend preview.
 * When Tauri v2 backend (`rustterm-core`) is attached, `sendTerminalCommand`
 * routes to `invoke("tab_write", ...)` instead of this simulator.
 */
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
