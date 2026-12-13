import { useState } from "react";
import type { BotSummary, ConnectionState, HealthResponse, SandboxCapability } from "../types";

interface TopBarProps {
  daemonUrl: string;
  onChangeDaemonUrl: (url: string) => void;
  connectionState: ConnectionState;
  health: HealthResponse | null;
  activeBot: BotSummary | null;
  tokensPerSec: number;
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

function interpretSandboxCapability(
  health: HealthResponse | null,
  connectionState: ConnectionState,
): SandboxDisplay {
  if (!health || connectionState === "disconnected") {
    return {
      enforced: false,
      label: "SANDBOX: UNAVAILABLE",
      detail: "Daemon is disconnected; sandbox enforcement cannot be verified.",
    };
  }

  const cap: SandboxCapability | null | undefined = health.sandbox_capability;
  if (!cap) {
    return {
      enforced: false,
      label: "SANDBOX: UNAVAILABLE",
      detail:
        "Daemon did not report sandbox_capability. Failing closed — never assuming sandboxed.",
    };
  }

  if ("Enforced" in cap && cap.Enforced && typeof cap.Enforced.backend === "string") {
    return {
      enforced: true,
      label: `ENFORCED: ${cap.Enforced.backend}`,
      detail: `OS-level sandbox actively enforced via ${cap.Enforced.backend}.`,
    };
  }

  if ("Unavailable" in cap && cap.Unavailable) {
    return {
      enforced: false,
      label: "UNAVAILABLE",
      detail: cap.Unavailable.reason || "OS-level sandboxing is unavailable (fail-closed).",
    };
  }

  return {
    enforced: false,
    label: "UNAVAILABLE",
    detail: "Unrecognized sandbox capability state.",
  };
}

export function TopBar({
  daemonUrl,
  onChangeDaemonUrl,
  connectionState,
  health,
  activeBot,
  tokensPerSec,
  killingAll,
  revivingAll,
  onKillAll,
  onReviveAll,
}: TopBarProps) {
  const [editingUrl, setEditingUrl] = useState(false);
  const [draftUrl, setDraftUrl] = useState(daemonUrl);

  const sandbox = interpretSandboxCapability(health, connectionState);
  const isGlobalKilled = Boolean(health?.global_killed);

  const handleSaveUrl = (e: React.FormEvent) => {
    e.preventDefault();
    onChangeDaemonUrl(draftUrl);
    setEditingUrl(false);
  };

  return (
    <header className="topbar">
      <div className="topbar-left">
        <div className="brand">
          <span className="brand-mark" aria-hidden="true">
            N
          </span>
          <span className="brand-name">NIRMATA</span>
        </div>

        <div className="daemon-conn">
          <span
            className={`conn-dot conn-${connectionState}`}
            title={`WebSocket: ${connectionState}`}
          />
          {editingUrl ? (
            <form className="daemon-url-form" onSubmit={handleSaveUrl}>
              <input
                id="daemon-url-input"
                name="daemonUrl"
                type="text"
                className="daemon-url-input"
                value={draftUrl}
                onChange={(e) => setDraftUrl(e.target.value)}
                aria-label="Daemon URL"
                autoFocus
              />
              <button type="submit" className="btn-xs btn-neutral">
                Apply
              </button>
              <button
                type="button"
                className="btn-xs btn-ghost"
                onClick={() => {
                  setDraftUrl(daemonUrl);
                  setEditingUrl(false);
                }}
              >
                Cancel
              </button>
            </form>
          ) : (
            <button
              type="button"
              className="daemon-url-btn"
              onClick={() => {
                setDraftUrl(daemonUrl);
                setEditingUrl(true);
              }}
              title="Click to configure daemon URL"
            >
              <span className="daemon-url-text mono">{daemonUrl}</span>
              <span className="conn-label">{connectionState}</span>
            </button>
          )}
        </div>
      </div>

      <div className="topbar-center">
        <div
          className="telemetry-pill telemetry-pill-model"
          title={activeBot ? `Active bot local model: ${activeBot.model}` : "Active bot local model"}
        >
          <span className="pill-key">MODEL</span>
          <span className="pill-val mono">
            {activeBot ? activeBot.model : "no bot selected"}
          </span>
        </div>
        <div
          className="telemetry-pill telemetry-pill-speed"
          title="Observed generation throughput"
        >
          <span className="pill-key">SPEED</span>
          <span className="pill-val mono">
            {tokensPerSec > 0 ? `${tokensPerSec.toFixed(1)} tok/s` : "0.0 tok/s"}
          </span>
        </div>
        <div
          className={`sandbox-badge ${sandbox.enforced ? "sandbox-enforced" : "sandbox-unavailable"}`}
          title={sandbox.detail}
        >
          <span className="sandbox-dot" />
          <span className="mono">{sandbox.label}</span>
        </div>
      </div>

      <div className="topbar-right">
        {isGlobalKilled && (
          <button
            type="button"
            className="revive-all-btn"
            onClick={onReviveAll}
            disabled={revivingAll}
            title="Clear global kill switch and revive all bots to idle (POST /api/reset-all)"
          >
            <span className="revive-icon" aria-hidden="true">
              ↻
            </span>
            {revivingAll ? "REVIVING..." : "REVIVE ALL"}
          </button>
        )}
        <button
          type="button"
          className={`kill-all-btn ${isGlobalKilled ? "kill-all-active" : ""}`}
          onClick={onKillAll}
          disabled={killingAll}
          title="Immediately terminate every bot and all sandboxed child processes (POST /api/kill-all)"
        >
          <span className="kill-icon" aria-hidden="true">
            ■
          </span>
          {killingAll
            ? "KILLING ALL..."
            : isGlobalKilled
              ? "GLOBAL KILL ACTIVE"
              : "KILL ALL"}
        </button>
      </div>
    </header>
  );
}
