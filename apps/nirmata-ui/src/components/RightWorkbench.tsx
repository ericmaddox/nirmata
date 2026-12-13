import { useState } from "react";
import type { BotTapeResponse, TapeEvent, WorkbenchState } from "../types";
import { copyToClipboard, formatDisplayPath } from "../utils";

interface RightWorkbenchProps {
  botId: string | null;
  workbench: WorkbenchState | null;
  tape: BotTapeResponse | null;
  tapeLoading: boolean;
  tapeError: string | null;
  onRefreshTape: () => void;
}

type WorkbenchTab = "diffs" | "terminal" | "browser" | "tape";

function formatNumber(n: number): string {
  return n.toLocaleString();
}

function normalizeImageSrc(b64: string): string {
  const trimmed = b64.trim();
  if (trimmed.startsWith("data:image/")) {
    return trimmed;
  }
  return `data:image/png;base64,${trimmed}`;
}

function formatTapeTimestamp(iso: string): string {
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    });
  } catch {
    return iso;
  }
}

function formatJson(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

function TapeEventRow({ event }: { event: TapeEvent }) {
  const [expanded, setExpanded] = useState(false);

  return (
    <div className="tape-event-card">
      <button
        type="button"
        className="tape-event-header"
        onClick={() => setExpanded((prev) => !prev)}
        aria-expanded={expanded}
      >
        <span className="tool-chevron">{expanded ? "▾" : "▸"}</span>
        <span className="tape-seq mono">#{event.seq}</span>
        <span className="tape-type mono">{event.event_type}</span>
        {event.redacted_fields.length > 0 && (
          <span
            className="tape-redacted-badge mono"
            title={`Redacted fields: ${event.redacted_fields.join(", ")}`}
          >
            REDACTED ({event.redacted_fields.length})
          </span>
        )}
        <span className="tape-time mono" title={event.timestamp_utc}>
          {formatTapeTimestamp(event.timestamp_utc)}
        </span>
      </button>
      {expanded && (
        <div className="tape-event-body">
          <div className="tape-hash-meta mono" title={event.event_hash}>
            hash: {event.event_hash.slice(0, 16)}… · prev: {event.prev_hash.slice(0, 12)}…
          </div>
          <pre className="code-block code-output mono">{formatJson(event.payload)}</pre>
        </div>
      )}
    </div>
  );
}

export function RightWorkbench({
  botId,
  workbench,
  tape,
  tapeLoading,
  tapeError,
  onRefreshTape,
}: RightWorkbenchProps) {
  const [activeTab, setActiveTab] = useState<WorkbenchTab>("diffs");
  const [copiedHash, setCopiedHash] = useState<string | null>(null);

  const promptTokens = workbench?.prompt_tokens ?? 0;
  const completionTokens = workbench?.completion_tokens ?? 0;
  const reasoningTokens = workbench?.reasoning_tokens ?? 0;
  const maxContext = workbench?.max_context_tokens ?? 0;
  const tokPerSec = workbench?.tokens_per_sec ?? 0;

  const totalTokens = promptTokens + completionTokens + reasoningTokens;
  const pctTotal =
    maxContext > 0 ? Math.min(100, (totalTokens / maxContext) * 100) : 0;
  const pctPrompt =
    maxContext > 0 ? Math.min(100, (promptTokens / maxContext) * 100) : 0;
  const pctCompletion =
    maxContext > 0
      ? Math.min(100 - pctPrompt, (completionTokens / maxContext) * 100)
      : 0;
  const pctReasoning =
    maxContext > 0
      ? Math.min(
          100 - pctPrompt - pctCompletion,
          (reasoningTokens / maxContext) * 100,
        )
      : 0;

  const diffs = workbench?.diffs ?? [];
  const terminalLines = workbench?.terminal_lines ?? [];
  const screenshot = workbench?.browser_screenshot_b64 ?? null;
  const tapeEvents = tape?.events ?? [];
  const reversedTapeEvents = [...tapeEvents].reverse();

  const handleCopySha = async (sha: string) => {
    const ok = await copyToClipboard(sha);
    if (ok) {
      setCopiedHash(sha);
      window.setTimeout(() => {
        setCopiedHash((prev) => (prev === sha ? null : prev));
      }, 1500);
    }
  };

  return (
    <aside className="col-right">
      <section className="telemetry-panel">
        <div className="panel-header">
          <span className="panel-title">CONTEXT & TELEMETRY</span>
          <span className="mono tok-rate">
            {tokPerSec > 0 ? `${tokPerSec.toFixed(1)} tok/s` : "0.0 tok/s"}
          </span>
        </div>

        <div className="telemetry-body">
          <div className="token-summary-row mono">
            <span>
              {formatNumber(totalTokens)} /{" "}
              {maxContext > 0 ? formatNumber(maxContext) : "—"} tokens
            </span>
            <span className={pctTotal >= 85 ? "text-amber" : "text-muted"}>
              {pctTotal.toFixed(1)}%
            </span>
          </div>

          <div
            className="token-bar"
            role="progressbar"
            aria-valuenow={Math.round(pctTotal)}
            aria-valuemin={0}
            aria-valuemax={100}
            title={`Prompt: ${promptTokens} | Completion: ${completionTokens} | Reasoning: ${reasoningTokens}`}
          >
            <div
              className="token-seg seg-prompt"
              style={{ width: `${pctPrompt}%` }}
            />
            <div
              className="token-seg seg-completion"
              style={{ width: `${pctCompletion}%` }}
            />
            <div
              className="token-seg seg-reasoning"
              style={{ width: `${pctReasoning}%` }}
            />
          </div>

          <div className="token-breakdown">
            <div className="token-stat">
              <span className="legend-dot dot-prompt" />
              <span className="stat-label">Prompt</span>
              <span className="stat-val mono">{formatNumber(promptTokens)}</span>
            </div>
            <div className="token-stat">
              <span className="legend-dot dot-completion" />
              <span className="stat-label">Completion</span>
              <span className="stat-val mono">{formatNumber(completionTokens)}</span>
            </div>
            <div className="token-stat">
              <span className="legend-dot dot-reasoning" />
              <span className="stat-label">Reasoning</span>
              <span className="stat-val mono">{formatNumber(reasoningTokens)}</span>
            </div>
          </div>
        </div>
      </section>

      <div className="workbench-tabs" role="tablist">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "diffs"}
          className={`wb-tab ${activeTab === "diffs" ? "wb-tab-active" : ""}`}
          title="File Diffs"
          onClick={() => setActiveTab("diffs")}
        >
          Diffs <span className="tab-count mono">{diffs.length}</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "terminal"}
          className={`wb-tab ${activeTab === "terminal" ? "wb-tab-active" : ""}`}
          onClick={() => setActiveTab("terminal")}
        >
          Terminal <span className="tab-count mono">{terminalLines.length}</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "browser"}
          className={`wb-tab ${activeTab === "browser" ? "wb-tab-active" : ""}`}
          onClick={() => setActiveTab("browser")}
        >
          Browser {screenshot ? <span className="tab-dot" /> : null}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "tape"}
          className={`wb-tab ${activeTab === "tape" ? "wb-tab-active" : ""}`}
          title="Audit Tape"
          onClick={() => {
            setActiveTab("tape");
            if (botId) {
              onRefreshTape();
            }
          }}
        >
          Tape <span className="tab-count mono">{tapeEvents.length}</span>
        </button>
      </div>

      <div className="workbench-content">
        {activeTab === "diffs" && (
          <div className={diffs.length === 0 ? "workbench-empty-wrap" : "diffs-list"}>
            {diffs.length === 0 ? (
              <div className="workbench-empty-card">
                <div className="placeholder-title">No File Diffs</div>
                <div className="placeholder-sub">
                  Modified files with verified SHA-256 digests will appear here live.
                </div>
              </div>
            ) : (
              diffs.map((diff) => {
                const isCopied = copiedHash === diff.sha256;
                return (
                  <article key={diff.path} className="diff-card">
                    <div className="diff-card-header">
                      <span className="diff-path mono" title={diff.path}>
                        {formatDisplayPath(diff.path)}
                      </span>
                      <div className="diff-hash-group">
                        <span className="diff-hash mono" title={diff.sha256}>
                          sha256:{diff.sha256.slice(0, 12)}
                        </span>
                        <button
                          type="button"
                          className={`copy-hash-btn ${isCopied ? "copy-hash-copied" : ""}`}
                          onClick={() => void handleCopySha(diff.sha256)}
                          title={`Copy full SHA-256: ${diff.sha256}`}
                        >
                          {isCopied ? "Copied" : "Copy SHA-256"}
                        </button>
                      </div>
                    </div>
                    <pre className="diff-preview mono">
                      {diff.preview || "(empty file)"}
                    </pre>
                  </article>
                );
              })
            )}
          </div>
        )}

        {activeTab === "terminal" && (
          <div className={terminalLines.length === 0 ? "workbench-empty-wrap" : "terminal-view mono"}>
            {terminalLines.length === 0 ? (
              <div className="workbench-empty-card">
                <div className="placeholder-title">No Terminal Output</div>
                <div className="placeholder-sub">
                  Command stdout and stderr captured from sandboxed tools will appear here.
                </div>
              </div>
            ) : (
              terminalLines.map((line, idx) => (
                <div key={idx} className="terminal-line">
                  <span className="terminal-lineno">{idx + 1}</span>
                  <span className="terminal-text">{line}</span>
                </div>
              ))
            )}
          </div>
        )}

        {activeTab === "browser" && (
          <div className="workbench-empty-wrap">
            {screenshot ? (
              <img
                src={normalizeImageSrc(screenshot)}
                alt="Live browser screenshot"
                className="browser-screenshot"
              />
            ) : (
              <div className="workbench-empty-card">
                <div className="placeholder-title">No Browser Capture</div>
                <div className="placeholder-sub">
                  Screenshots emitted by browser tools will appear here live.
                </div>
              </div>
            )}
          </div>
        )}

        {activeTab === "tape" && (
          <div className="tape-view">
            <div className="tape-toolbar">
              {tape ? (
                <span
                  className={`tape-chain-badge mono ${
                    tape.chain_valid ? "tape-chain-valid" : "tape-chain-tampered"
                  }`}
                >
                  {tape.chain_valid ? "CHAIN VERIFIED" : "TAMPERED"} · {tape.verified_count}
                </span>
              ) : (
                <span className="tape-chain-badge tape-chain-pending mono">
                  {tapeLoading ? "VERIFYING…" : "NO TAPE LOADED"}
                </span>
              )}
              <button
                type="button"
                className="btn-xs btn-neutral"
                disabled={!botId || tapeLoading}
                onClick={onRefreshTape}
              >
                {tapeLoading ? "Refreshing…" : "Refresh"}
              </button>
            </div>

            {tapeError && (
              <div className="tape-error-banner mono">{tapeError}</div>
            )}

            {reversedTapeEvents.length === 0 ? (
              <div className="workbench-empty-wrap">
                <div className="workbench-empty-card">
                  <div className="placeholder-title">No Audit Tape Events</div>
                  <div className="placeholder-sub">
                    Hash-chained audit events for this bot will appear here as actions execute.
                  </div>
                </div>
              </div>
            ) : (
              <div className="tape-events-list">
                {reversedTapeEvents.map((event) => (
                  <TapeEventRow key={`${event.seq}-${event.event_hash}`} event={event} />
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </aside>
  );
}
