import { useState } from "react";
import {
  FileDown,
  OctagonX,
  Plug,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
} from "lucide-react";
import { daemonToken } from "../api";
import { BotAvatar } from "./BotAvatar";
import type {
  BotSummary,
  ConnectionState,
  HealthResponse,
  SandboxCapability,
} from "../types";

interface TopBarProps {
  daemonUrl: string;
  onChangeDaemonUrl: (url: string, token?: string) => void;
  connectionState: ConnectionState;
  health: HealthResponse | null;
  activeBot: BotSummary | null;
  teamRoomOpen?: boolean;
  botCount?: number;
  tokensPerSec: number;
  modelDrawerOpen: boolean;
  onToggleModelDrawer: () => void;
  mcpDrawerOpen: boolean;
  onToggleMcpDrawer: () => void;
  exportingDiagnostics?: boolean;
  onExportDiagnostics?: () => void;
  killingAll: boolean;
  revivingAll: boolean;
  onKillAll: () => void;
  onReviveAll: () => void;
}

interface SandboxDisplay {
  enforced: boolean;
  label: string;
  detail: string;
}

function formatDisplayHost(url: string): string {
  return url.replace(/^https?:\/\//i, "").replace(/\/+$/, "");
}

function interpretSandboxCapability(
  health: HealthResponse | null,
  connectionState: ConnectionState,
): SandboxDisplay {
  if (!health || connectionState === "disconnected") {
    return {
      enforced: false,
      label: "Sandbox off",
      detail: "Daemon is disconnected; sandbox enforcement cannot be verified.",
    };
  }

  const cap: SandboxCapability | null | undefined = health.sandbox_capability;
  if (!cap) {
    return {
      enforced: false,
      label: "Sandbox off",
      detail:
        "Daemon did not report sandbox_capability. Failing closed — never assuming sandboxed.",
    };
  }

  if (
    "Enforced" in cap &&
    cap.Enforced &&
    typeof cap.Enforced.backend === "string"
  ) {
    return {
      enforced: true,
      label: cap.Enforced.backend,
      detail: `OS-level sandbox actively enforced via ${cap.Enforced.backend}.`,
    };
  }

  if ("Unavailable" in cap && cap.Unavailable) {
    return {
      enforced: false,
      label: "Sandbox off",
      detail:
        cap.Unavailable.reason ||
        "OS-level sandboxing is unavailable (fail-closed).",
    };
  }

  return {
    enforced: false,
    label: "Sandbox off",
    detail: "Unrecognized sandbox capability state.",
  };
}

function NirmataMark() {
  return (
    <svg
      className="brand-svg"
      width="18"
      height="18"
      viewBox="0 0 18 18"
      fill="none"
      aria-hidden="true"
    >
      <rect
        x="0.75"
        y="0.75"
        width="16.5"
        height="16.5"
        rx="4.25"
        fill="#16161a"
        stroke="rgba(255,255,255,0.14)"
        strokeWidth="1.1"
      />
      <path
        d="M5.25 12.75V5.25H6.95L11.05 10.65V5.25H12.75V12.75H11.05L6.95 7.35V12.75H5.25Z"
        fill="#ededef"
      />
    </svg>
  );
}

export function TopBar({
  daemonUrl,
  onChangeDaemonUrl,
  connectionState,
  health,
  activeBot,
  teamRoomOpen = false,
  botCount = 0,
  modelDrawerOpen,
  onToggleModelDrawer,
  mcpDrawerOpen,
  onToggleMcpDrawer,
  exportingDiagnostics = false,
  onExportDiagnostics,
  killingAll,
  revivingAll,
  onKillAll,
  onReviveAll,
}: TopBarProps) {
  const [editingUrl, setEditingUrl] = useState(false);
  const [draftUrl, setDraftUrl] = useState(daemonUrl);
  const [draftToken, setDraftToken] = useState(() => daemonToken() ?? "");

  const sandbox = interpretSandboxCapability(health, connectionState);
  const isGlobalKilled = Boolean(health?.global_killed);

  const handleSaveUrl = (e: React.FormEvent) => {
    e.preventDefault();
    onChangeDaemonUrl(draftUrl, draftToken);
    setEditingUrl(false);
  };

  return (
    <header className="topbar">
      <div className="topbar-left">
        <div className="brand">
          <NirmataMark />
          <span className="brand-name">Nirmata</span>
        </div>

        <span className="topbar-divider" aria-hidden="true" />

        <div className="daemon-conn">
          <button
            type="button"
            className="daemon-url-btn"
            onClick={() => {
              setDraftUrl(daemonUrl);
              setDraftToken(daemonToken() ?? "");
              setEditingUrl((prev) => !prev);
            }}
            aria-expanded={editingUrl}
            title={`Daemon ${daemonUrl} (${connectionState}) — click to edit`}
          >
            <span
              className={`conn-dot conn-${connectionState}`}
              aria-hidden="true"
            />
            <span className="daemon-url-text mono">
              {formatDisplayHost(daemonUrl)}
            </span>
          </button>

          {editingUrl && (
            <form
              className="daemon-url-popover"
              onSubmit={handleSaveUrl}
              role="dialog"
              aria-label="Daemon connection settings"
            >
              <div className="daemon-url-popover-fields">
                <input
                  id="daemon-url-input"
                  name="daemonUrl"
                  type="text"
                  className="daemon-url-input mono"
                  value={draftUrl}
                  onChange={(e) => setDraftUrl(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Escape") {
                      e.preventDefault();
                      setDraftUrl(daemonUrl);
                      setDraftToken(daemonToken() ?? "");
                      setEditingUrl(false);
                    }
                  }}
                  placeholder="http://127.0.0.1:7742"
                  aria-label="Daemon URL"
                  autoFocus
                />
                <input
                  id="daemon-token-input"
                  name="daemonToken"
                  type="password"
                  className="daemon-url-input mono"
                  value={draftToken}
                  onChange={(e) => setDraftToken(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Escape") {
                      e.preventDefault();
                      setDraftUrl(daemonUrl);
                      setDraftToken(daemonToken() ?? "");
                      setEditingUrl(false);
                    }
                  }}
                  placeholder="Token (optional)"
                  aria-label="Daemon bearer token"
                  autoComplete="off"
                />
              </div>
              <div className="daemon-url-popover-actions">
                <button
                  type="button"
                  className="btn-xs btn-ghost"
                  onClick={() => {
                    setDraftUrl(daemonUrl);
                    setDraftToken(daemonToken() ?? "");
                    setEditingUrl(false);
                  }}
                >
                  Cancel
                </button>
                <button type="submit" className="btn-xs btn-primary">
                  Apply
                </button>
              </div>
            </form>
          )}
        </div>
      </div>

      <div className="topbar-center">
        {teamRoomOpen ? (
          <div
            className="topbar-active-context"
            title={`Team Room · ${botCount} ${botCount === 1 ? "agent" : "agents"}`}
          >
            <span className="topbar-bot-name">Team Room</span>
            <span className="topbar-sep" aria-hidden="true">
              ·
            </span>
            <span className="topbar-model-name mono">
              {botCount} {botCount === 1 ? "agent" : "agents"}
            </span>
          </div>
        ) : activeBot ? (
          <div
            className="topbar-active-context"
            title={`${activeBot.name} · ${activeBot.provider ?? "ollama"}/${activeBot.model}`}
          >
            <BotAvatar
              botId={activeBot.id}
              botName={activeBot.name}
              avatarVersion={activeBot.avatar_version}
              avatarRecipe={activeBot.avatar_recipe}
              daemonUrl={daemonUrl}
              size={16}
            />
            <span className="topbar-bot-name">{activeBot.name}</span>
            <span className="topbar-sep" aria-hidden="true">
              ·
            </span>
            <span className="topbar-model-name mono">{activeBot.model}</span>
          </div>
        ) : (
          <span className="topbar-empty-context">No agent selected</span>
        )}
      </div>

      <div className="topbar-right">
        <button
          type="button"
          className={`topbar-models-btn ${
            modelDrawerOpen ? "topbar-models-btn-active" : ""
          }`}
          onClick={onToggleModelDrawer}
          aria-pressed={modelDrawerOpen}
          title="Configure model providers, API key vault, and daily spend caps"
        >
          <SlidersHorizontal size={13} strokeWidth={1.6} aria-hidden="true" />
          <span className="topbar-btn-label">Models</span>
        </button>

        <button
          type="button"
          className={`topbar-models-btn ${
            mcpDrawerOpen ? "topbar-models-btn-active" : ""
          }`}
          onClick={onToggleMcpDrawer}
          aria-pressed={mcpDrawerOpen}
          title="Inspect governed MCP servers and pin SHA-256 tool schemas"
        >
          <Plug size={13} strokeWidth={1.6} aria-hidden="true" />
          <span className="topbar-btn-label">MCP</span>
        </button>

        {onExportDiagnostics && (
          <button
            type="button"
            className="topbar-models-btn"
            onClick={onExportDiagnostics}
            disabled={exportingDiagnostics}
            title="Download a redacted diagnostics JSON bundle (secrets stripped)"
          >
            <FileDown size={13} strokeWidth={1.6} aria-hidden="true" />
            <span className="topbar-secondary-label">
              {exportingDiagnostics ? "Exporting…" : "Diagnostics"}
            </span>
          </button>
        )}

        <span className="topbar-divider" aria-hidden="true" />

        <div
          className={`sandbox-status ${sandbox.enforced ? "sandbox-enforced" : "sandbox-off"}`}
          title={sandbox.detail}
        >
          {sandbox.enforced ? (
            <ShieldCheck size={14} strokeWidth={1.6} aria-hidden="true" />
          ) : (
            <ShieldAlert size={14} strokeWidth={1.6} aria-hidden="true" />
          )}
          <span className="sandbox-label">{sandbox.label}</span>
        </div>

        <span className="topbar-divider" aria-hidden="true" />

        {isGlobalKilled ? (
          <button
            type="button"
            className="topbar-revive-btn"
            onClick={onReviveAll}
            disabled={revivingAll}
            title="Clear global kill switch and revive all agents to idle (POST /api/reset-all)"
          >
            <RotateCcw size={14} strokeWidth={1.6} aria-hidden="true" />
            <span>{revivingAll ? "Reviving…" : "Revive all"}</span>
          </button>
        ) : (
          <button
            type="button"
            className="topbar-kill-btn"
            onClick={onKillAll}
            disabled={killingAll}
            title="Immediately terminate every agent and all sandboxed child processes (POST /api/kill-all)"
          >
            <OctagonX size={14} strokeWidth={1.6} aria-hidden="true" />
            <span>{killingAll ? "Stopping…" : "Stop all"}</span>
          </button>
        )}
      </div>
    </header>
  );
}
