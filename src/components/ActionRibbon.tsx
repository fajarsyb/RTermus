import { memo } from "react";
import {
  ArrowLeftRight,
  Columns2,
  FileText,
  Layers,
  Lock,
  Play,
  Plus,
  Server,
  Sparkles,
  Settings,
  Unlock,
  Wrench,
  Zap,
} from "lucide-react";
import type { SidebarMode, SplitMode } from "../types/rustterm";

interface ActionRibbonProps {
  sidebarMode: SidebarMode;
  splitMode: SplitMode;
  multiExec: boolean;
  syntaxHighlight: boolean;
  loggingEnabled: boolean;
  vaultUnlocked: boolean;
  onNewSession: () => void;
  onQuickLocal: () => void;
  onSelectSidebar: (mode: SidebarMode) => void;
  onToggleMultiExec: () => void;
  onChangeSplit: (mode: SplitMode) => void;
  onToggleHighlight: () => void;
  onToggleLogging: () => void;
  onToggleVault: () => void;
  onOpenToolsSuite: () => void;
  onOpenSettings: () => void;
}

function ActionRibbonImpl({
  sidebarMode,
  splitMode,
  multiExec,
  syntaxHighlight,
  loggingEnabled,
  vaultUnlocked,
  onNewSession,
  onQuickLocal,
  onSelectSidebar,
  onToggleMultiExec,
  onChangeSplit,
  onToggleHighlight,
  onToggleLogging,
  onToggleVault,
  onOpenToolsSuite,
  onOpenSettings,
}: ActionRibbonProps) {
  return (
    <div className="action-ribbon">
      <div className="ribbon-group">
        <button className="ribbon-btn primary" onClick={onNewSession} title="Create a new SSH, Local, Serial, or Telnet session">
          <Plus size={15} />
          <span>Session</span>
        </button>

        <button className="ribbon-btn" onClick={onQuickLocal} title="Open a local shell tab">
          <Zap size={14} color="#38bdf8" />
          <span>Local PTY</span>
        </button>

        <button
          className={`ribbon-btn ${sidebarMode === "tunnels" ? "active" : ""}`}
          onClick={() => onSelectSidebar("tunnels")}
          title="SSH Port Forwarding Manager"
        >
          <ArrowLeftRight size={14} />
          <span>Tunnels</span>
        </button>

        <button
          className={`ribbon-btn ${multiExec ? "warn-active" : ""}`}
          onClick={onToggleMultiExec}
          title="Broadcast commands to all open terminal tabs simultaneously"
        >
          <Layers size={14} />
          <span>MultiExec</span>
        </button>

        <button
          className={`ribbon-btn ${sidebarMode === "macros" ? "active" : ""}`}
          onClick={() => onSelectSidebar("macros")}
          title="Command Snippets & Macros"
        >
          <Play size={14} />
          <span>Macros</span>
        </button>

        <button
          className={`ribbon-btn ${sidebarMode === "servers" ? "active" : ""}`}
          onClick={() => onSelectSidebar("servers")}
          title="Built-in TFTP, HTTP, Syslog & FTP Servers"
        >
          <Server size={14} />
          <span>Servers</span>
        </button>

        <button className="ribbon-btn" onClick={onOpenToolsSuite} title="Network Scanner, Subnet Calc, Config Diff & Packages">
          <Wrench size={14} color="#38bdf8" />
          <span>Tools</span>
        </button>

        <button className="ribbon-btn" onClick={onOpenSettings} title="RTermus Settings & Customizer">
          <Settings size={14} />
          <span>Settings</span>
        </button>

        <div className="ribbon-divider" />

        <div className="split-selector" title="Terminal Split Layout">
          <Columns2 size={13} color="#5c6982" style={{ margin: "0 4px" }} />
          {(
            [
              ["1", "1"],
              ["2v", "2V"],
              ["2h", "2H"],
              ["4", "2×2"],
            ] as [SplitMode, string][]
          ).map(([mode, label]) => (
            <button
              key={mode}
              className={`split-btn ${splitMode === mode ? "active" : ""}`}
              onClick={() => onChangeSplit(mode)}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      <div className="ribbon-group">
        <button className="status-pill" onClick={onToggleHighlight} title="Toggle terminal syntax highlighting">
          <Sparkles size={12} color={syntaxHighlight ? "#38bdf8" : "#5c6982"} />
          <span>Highlight: {syntaxHighlight ? "ON" : "OFF"}</span>
        </button>

        <button className="status-pill" onClick={onToggleLogging} title="Toggle automatic session file logging">
          <FileText size={12} color={loggingEnabled ? "#22c55e" : "#5c6982"} />
          <span>Logging: {loggingEnabled ? "ON" : "OFF"}</span>
        </button>

        <button className="status-pill" onClick={onToggleVault} title="Lock or unlock encrypted credential vault">
          {vaultUnlocked ? <Unlock size={12} color="#22c55e" /> : <Lock size={12} color="#ef4444" />}
          <span>{vaultUnlocked ? "Vault Unlocked" : "Vault Locked"}</span>
        </button>
      </div>
    </div>
  );
}

export const ActionRibbon = memo(ActionRibbonImpl);
