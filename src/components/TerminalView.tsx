import { useEffect, useRef } from "react";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import type { TerminalTab } from "../types/rustterm";
import {
  applySyntaxHighlight,
  executeMockCommand,
  getPrompt,
  isTauriRuntime,
  rusttermIpc,
} from "../lib/ipc";

interface TerminalViewProps {
  tab: TerminalTab;
  syntaxHighlight: boolean;
  multiExec?: boolean;
  multiExecTargetIds?: string[];
  externalCommand?: { seq: number; command: string } | null;
  onReady?: (tabId: string, cols: number, rows: number) => void;
  onCwdChange?: (tabId: string, newCwd: string) => void;
  onCommandSubmitted?: (tabId: string, command: string) => void;
}

export function TerminalView({
  tab,
  syntaxHighlight,
  multiExec = false,
  multiExecTargetIds = [],
  externalCommand,
  onReady,
  onCwdChange,
  onCommandSubmitted,
}: TerminalViewProps) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const lineBufRef = useRef<string>("");
  const tabRef = useRef(tab);
  const highlightRef = useRef(syntaxHighlight);
  const multiExecRef = useRef(multiExec);
  const multiTargetsRef = useRef(multiExecTargetIds);

  tabRef.current = tab;
  highlightRef.current = syntaxHighlight;
  multiExecRef.current = multiExec;
  multiTargetsRef.current = multiExecTargetIds;

  const runMockCommand = (rawCmd: string, echo = false) => {
    const term = termRef.current;
    if (!term) return;
    if (echo) {
      term.write(rawCmd);
    }
    term.write("\r\n");
    const result = executeMockCommand(tabRef.current, rawCmd);
    if (result.clear) {
      term.clear();
    } else {
      for (const line of result.lines) {
        term.writeln(applySyntaxHighlight(line, highlightRef.current));
      }
    }
    if (result.newCwd && onCwdChange) {
      onCwdChange(tabRef.current.id, result.newCwd);
    }
    term.write(getPrompt({ ...tabRef.current, cwd: result.newCwd ?? tabRef.current.cwd }));
  };

  useEffect(() => {
    const el = hostRef.current;
    if (!el) return;

    const native = isTauriRuntime();
    let cancelled = false;
    let unlistenOutput: (() => void) | null = null;

    const term = new Terminal({
      cursorBlink: true,
      fontFamily: '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace',
      fontSize: 13,
      lineHeight: 1.38,
      theme: {
        background: "#0a0e14",
        foreground: "#e6edf3",
        cursor: "#f97316",
        cursorAccent: "#0a0e14",
        selectionBackground: "rgba(249, 115, 22, 0.28)",
        black: "#131926",
        red: "#ef4444",
        green: "#22c55e",
        yellow: "#f59e0b",
        blue: "#3b82f6",
        magenta: "#c084fc",
        cyan: "#38bdf8",
        white: "#e6edf3",
        brightBlack: "#5c6982",
      },
    });

    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(el);
    try {
      fit.fit();
    } catch {
      // ignore initial hidden pane fit
    }
    termRef.current = term;

    if (native) {
      rusttermIpc
        .onTerminalOutput((ev) => {
          if (cancelled || ev.tab_id !== tabRef.current.id) return;
          term.write(ev.data);
          if (ev.cwd && onCwdChange) {
            onCwdChange(tabRef.current.id, ev.cwd);
          }
        })
        .then((fn) => {
          if (cancelled) {
            fn();
          } else {
            unlistenOutput = fn;
            onReady?.(tabRef.current.id, Math.max(term.cols, 80), Math.max(term.rows, 24));
          }
        })
        .catch(() => {});
    } else {
      const banner =
        tab.protocol === "ssh"
          ? `[RustTerm] Connected to ${tab.hostLabel} via SSHv2 (ssh-ed25519 · TOFU Verified)`
          : tab.protocol === "serial"
            ? `[RustTerm] Serial console open on ${tab.hostLabel} (9600 8N1)`
            : `[RustTerm] Local PTY ready (${tab.hostLabel})`;
      term.writeln(applySyntaxHighlight(banner, highlightRef.current));

      if (tab.profile === "cisco") {
        term.writeln("");
        term.writeln(`${getPrompt(tab)}show ip interface brief`);
        const boot = executeMockCommand(tab, "show ip interface brief");
        for (const l of boot.lines) {
          term.writeln(applySyntaxHighlight(l, highlightRef.current));
        }
      } else if (tab.profile === "linux") {
        term.writeln("");
        term.writeln(`${getPrompt(tab)}systemctl status nginx`);
        const boot = executeMockCommand(tab, "systemctl status nginx");
        for (const l of boot.lines) {
          term.writeln(applySyntaxHighlight(l, highlightRef.current));
        }
      }

      term.writeln("");
      term.write(getPrompt(tab));
    }

    const disposeData = term.onData((data) => {
      if (native) {
        if (multiExecRef.current && multiTargetsRef.current.length > 0) {
          rusttermIpc.tabBroadcast(multiTargetsRef.current, data).catch(() => {});
        } else {
          rusttermIpc.tabWrite(tabRef.current.id, data).catch(() => {});
        }
        return;
      }

      if (data === "\r") {
        const cmd = lineBufRef.current;
        lineBufRef.current = "";
        runMockCommand(cmd, false);
        if (cmd.trim() && onCommandSubmitted) {
          onCommandSubmitted(tabRef.current.id, cmd);
        }
      } else if (data === "\u007f") {
        if (lineBufRef.current.length > 0) {
          lineBufRef.current = lineBufRef.current.slice(0, -1);
          term.write("\b \b");
        }
      } else if (data === "\u0003") {
        lineBufRef.current = "";
        term.write("^C\r\n" + getPrompt(tabRef.current));
      } else if (data >= " ") {
        lineBufRef.current += data;
        term.write(data);
      }
    });

    const ro = new ResizeObserver(() => {
      try {
        if (el.offsetWidth > 0 && el.offsetHeight > 0) {
          fit.fit();
          if (native && term.cols > 1 && term.rows > 0) {
            rusttermIpc.tabResize(tabRef.current.id, term.cols, term.rows).catch(() => {});
          }
        }
      } catch {
        // ignore hidden container fit
      }
    });
    ro.observe(el);

    return () => {
      cancelled = true;
      ro.disconnect();
      disposeData.dispose();
      if (unlistenOutput) unlistenOutput();
      term.dispose();
      termRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab.id]);

  // Execute injected command (from Macros or preview MultiExec)
  useEffect(() => {
    if (!externalCommand) return;
    if (isTauriRuntime()) {
      rusttermIpc.tabWrite(tabRef.current.id, `${externalCommand.command}\r`).catch(() => {});
      return;
    }
    runMockCommand(externalCommand.command, true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [externalCommand?.seq]);

  return <div ref={hostRef} className="xterm-host" />;
}
