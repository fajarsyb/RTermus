import { memo, useEffect, useRef } from "react";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import type { TerminalTab } from "../types/rustterm";
import {
  isTauriRuntime,
  rusttermIpc,
  subscribeTerminalClosed,
  subscribeTerminalOutput,
} from "../lib/ipc";
import { stripControlChars } from "../lib/validation";
import { expandSnippetTokens } from "../lib/macros";

interface TerminalViewProps {
  tab: TerminalTab;
  multiExec?: boolean;
  multiExecTargetIds?: string[];
  fontSize?: number;
  scrollback?: number;
  copyOnSelect?: boolean;
  externalCommand?: { seq: number; command: string } | null;
  onReady?: (tabId: string, cols: number, rows: number) => void;
  onCwdChange?: (tabId: string, newCwd: string) => void;
  onClosed?: (tabId: string, reason: string) => void;
  onRecordInput?: (tabId: string, data: string) => void;
  onBroadcastResult?: (results: Array<[string, string | null]>) => void;
}

function TerminalViewImpl({
  tab,
  multiExec = false,
  multiExecTargetIds = [],
  fontSize = 13,
  scrollback = 10000,
  copyOnSelect = true,
  externalCommand,
  onReady,
  onCwdChange,
  onClosed,
  onRecordInput,
  onBroadcastResult,
}: TerminalViewProps) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const tabRef = useRef(tab);
  const multiExecRef = useRef(multiExec);
  const multiTargetsRef = useRef(multiExecTargetIds);
  const copyOnSelectRef = useRef(copyOnSelect);
  const onCwdChangeRef = useRef(onCwdChange);
  const onClosedRef = useRef(onClosed);
  const onRecordInputRef = useRef(onRecordInput);
  const onBroadcastResultRef = useRef(onBroadcastResult);

  tabRef.current = tab;
  multiExecRef.current = multiExec;
  multiTargetsRef.current = multiExecTargetIds;
  copyOnSelectRef.current = copyOnSelect;
  onCwdChangeRef.current = onCwdChange;
  onClosedRef.current = onClosed;
  onRecordInputRef.current = onRecordInput;
  onBroadcastResultRef.current = onBroadcastResult;

  useEffect(() => {
    const el = hostRef.current;
    if (!el) return;

    const native = isTauriRuntime();
    let cancelled = false;
    let unlistenOutput: (() => void) | null = null;
    let unlistenClosed: (() => void) | null = null;

    const term = new Terminal({
      cursorBlink: true,
      fontFamily: '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace',
      fontSize,
      scrollback,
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
      // ignore hidden pane fit
    }
    termRef.current = term;
    fitRef.current = fit;

    const disposeSelection = term.onSelectionChange(() => {
      if (!copyOnSelectRef.current) return;
      const sel = term.getSelection();
      if (sel) {
        navigator.clipboard?.writeText(sel).catch(() => {});
      }
    });

    if (native) {
      subscribeTerminalOutput(tabRef.current.id, (ev) => {
        if (cancelled) return;
        term.write(ev.data);
        if (ev.cwd && onCwdChangeRef.current) {
          onCwdChangeRef.current(tabRef.current.id, ev.cwd);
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

      subscribeTerminalClosed(tabRef.current.id, (ev) => {
        if (cancelled) return;
        const safeReason = stripControlChars(ev.reason || "disconnected");
        term.writeln(`\r\n\x1b[1;33m[Session closed: ${safeReason}]\x1b[0m`);
        onClosedRef.current?.(tabRef.current.id, safeReason);
      })
        .then((fn) => {
          if (cancelled) fn();
          else unlistenClosed = fn;
        })
        .catch(() => {});
    } else {
      term.writeln(
        "\x1b[1;33m[RTermus] Native backend not detected. Launch desktop app via: npm run desktop\x1b[0m"
      );
    }

    const disposeData = term.onData((data) => {
      if (!native) return;
      onRecordInputRef.current?.(tabRef.current.id, data);
      if (multiExecRef.current && multiTargetsRef.current.length > 0) {
        rusttermIpc
          .tabBroadcast(multiTargetsRef.current, data)
          .then((res) => onBroadcastResultRef.current?.(res))
          .catch(() => {});
      } else {
        rusttermIpc.tabWrite(tabRef.current.id, data).catch(() => {});
      }
    });

    let resizeTimer: number | null = null;
    const ro = new ResizeObserver(() => {
      if (resizeTimer !== null) window.clearTimeout(resizeTimer);
      resizeTimer = window.setTimeout(() => {
        resizeTimer = null;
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
      }, 60);
    });
    ro.observe(el);

    return () => {
      cancelled = true;
      if (resizeTimer !== null) window.clearTimeout(resizeTimer);
      ro.disconnect();
      disposeSelection.dispose();
      disposeData.dispose();
      if (unlistenOutput) unlistenOutput();
      if (unlistenClosed) unlistenClosed();
      term.dispose();
      termRef.current = null;
      fitRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab.id]);

  // Apply live terminal appearance settings changes without re-creating the PTY session
  useEffect(() => {
    const term = termRef.current;
    if (!term) return;
    if (term.options.fontSize !== fontSize) {
      term.options.fontSize = fontSize;
      try {
        fitRef.current?.fit();
      } catch {
        // ignore hidden container fit
      }
    }
    if (term.options.scrollback !== scrollback) {
      term.options.scrollback = scrollback;
    }
  }, [fontSize, scrollback]);

  // Execute injected snippet/macro command
  useEffect(() => {
    if (!externalCommand || !isTauriRuntime()) return;
    const expanded = expandSnippetTokens(externalCommand.command);
    const endsWithControl =
      expanded.endsWith("\r") ||
      expanded.endsWith("\x03") ||
      expanded.endsWith("\x04") ||
      expanded.endsWith("\x1b");
    const payload = endsWithControl ? expanded : `${expanded}\r`;
    rusttermIpc.tabWrite(tabRef.current.id, payload).catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [externalCommand?.seq]);

  return <div ref={hostRef} className="xterm-host" />;
}

export const TerminalView = memo(TerminalViewImpl);
