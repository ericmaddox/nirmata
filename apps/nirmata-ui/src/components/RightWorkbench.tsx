import { useState } from "react";
import {
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  ExternalLink,
  FileDiff,
  Globe,
  Layers,
  RefreshCw,
  ScrollText,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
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

function openImageFullSize(dataUri: string): void {
  try {
    const commaIdx = dataUri.indexOf(",");
    if (commaIdx !== -1) {
      const header = dataUri.slice(0, commaIdx);
      const b64 = dataUri.slice(commaIdx + 1);
      const mimeMatch = /^data:([^;]+);base64$/i.exec(header);
      const mime = mimeMatch ? mimeMatch[1] : "image/png";
      const binary = atob(b64);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i += 1) {
        bytes[i] = binary.charCodeAt(i);
      }
      const blob = new Blob([bytes], { type: mime });
      const blobUrl = URL.createObjectURL(blob);
      window.open(blobUrl, "_blank", "noopener,noreferrer");
      window.setTimeout(() => URL.revokeObjectURL(blobUrl), 60_000);
      return;
    }
  } catch {
    // Fallback to direct data URI navigation if decoding fails.
  }
  window.open(dataUri, "_blank", "noopener,noreferrer");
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
    <div className="tape-event-row">
      <button
        type="button"
        className="tape-event-header"
        onClick={() => setExpanded((prev) => !prev)}
        aria-expanded={expanded}
      >
        <span className="tape-chevron" aria-hidden="true">
          {expanded ? (
            <ChevronDown size={13} strokeWidth={1.6} />
          ) : (
            <ChevronRight size={13} strokeWidth={1.6} />
          )}
        </span>
        <span className="tape-seq mono tabular">#{event.seq}</span>
        <span className="tape-type mono">{event.event_type}</span>
        {event.redacted_fields.length > 0 && (
          <span
            className="tape-redacted mono tabular"
            title={`Redacted fields: ${event.redacted_fields.join(", ")}`}
          >
            {event.redacted_fields.length} redacted
          </span>
        )}
        <span className="tape-time mono tabular" title={event.timestamp_utc}>
          {formatTapeTimestamp(event.timestamp_utc)}
        </span>
      </button>
      {expanded && (
        <div className="tape-event-body">
          <div className="tape-hash-meta mono tabular" title={event.event_hash}>
            hash {event.event_hash.slice(0, 14)} · prev {event.prev_hash.slice(0, 10)}
          </div>
          <pre className="code-surface code-output tape-json mono">
            {formatJson(event.payload)}
          </pre>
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
  const prefixTokens = workbench?.prefix_tokens ?? 0;
  const dynamicTokens = workbench?.dynamic_tokens ?? 0;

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
        <div className="telemetry-top-row">
          <span className="section-label">Context</span>
          <div className="telemetry-metrics mono tabular">
            <span className={pctTotal >= 85 ? "text-amber" : "text-primary"}>
              {formatNumber(totalTokens)}
            </span>
            <span className="text-muted">
              /{maxContext > 0 ? formatNumber(maxContext) : "—"}
            </span>
            <span className="telemetry-dot-sep" aria-hidden="true">
              ·
            </span>
            <span className="text-secondary">
              {tokPerSec > 0 ? `${tokPerSec.toFixed(1)}` : "0.0"} tok/s
            </span>
          </div>
        </div>

        <div
          className="token-bar"
          role="progressbar"
          aria-valuenow={Math.round(pctTotal)}
          aria-valuemin={0}
          aria-valuemax={100}
          title={`Prompt: ${promptTokens} · Completion: ${completionTokens} · Reasoning: ${reasoningTokens}`}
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

        <div className="token-legend tabular">
          <span className="legend-item">
            <span className="legend-dot dot-prompt" />
            <span>Prompt</span>
            <span className="legend-val mono">{formatNumber(promptTokens)}</span>
          </span>
          <span className="legend-item">
            <span className="legend-dot dot-completion" />
            <span>Completion</span>
            <span className="legend-val mono">
              {formatNumber(completionTokens)}
            </span>
          </span>
          <span className="legend-item">
            <span className="legend-dot dot-reasoning" />
            <span>Reasoning</span>
            <span className="legend-val mono">
              {formatNumber(reasoningTokens)}
            </span>
          </span>
        </div>

        <div className="token-cache-row tabular">
          <span
            className="token-cache-item"
            title="Estimated stable prefix tokens eligible for KV prefix caching"
          >
            <Layers size={11} strokeWidth={1.6} aria-hidden="true" />
            <span>Prefix (cached):</span>
            <span className="legend-val mono">
              ~{formatNumber(prefixTokens)} tok
            </span>
          </span>
          <span className="token-cache-sep" aria-hidden="true" />
          <span
            className="token-cache-item"
            title="Estimated per-turn dynamic context tokens"
          >
            <span>Dynamic:</span>
            <span className="legend-val mono">
              ~{formatNumber(dynamicTokens)} tok
            </span>
          </span>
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
          <span>Diffs</span>
          <span className="tab-count tabular">{diffs.length}</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "terminal"}
          className={`wb-tab ${activeTab === "terminal" ? "wb-tab-active" : ""}`}
          onClick={() => setActiveTab("terminal")}
        >
          <span>Terminal</span>
          <span className="tab-count tabular">{terminalLines.length}</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "browser"}
          className={`wb-tab ${activeTab === "browser" ? "wb-tab-active" : ""}`}
          onClick={() => setActiveTab("browser")}
        >
          <span>Browser</span>
          {screenshot ? <span className="tab-live-dot" /> : null}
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
          <span>Tape</span>
          <span className="tab-count tabular">{tapeEvents.length}</span>
        </button>
      </div>

      <div className="workbench-content">
        {activeTab === "diffs" && (
          <div className={diffs.length === 0 ? "wb-empty-state" : "diffs-list"}>
            {diffs.length === 0 ? (
              <>
                <FileDiff size={20} strokeWidth={1.5} className="wb-empty-icon" />
                <div className="wb-empty-title">No file diffs</div>
                <div className="wb-empty-sub">
                  Modified files with verified SHA-256 digests appear here.
                </div>
              </>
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
                        <span
                          className="diff-hash mono tabular"
                          title={diff.sha256}
                        >
                          {diff.sha256.slice(0, 10)}
                        </span>
                        <button
                          type="button"
                          className={`copy-icon-btn ${isCopied ? "copy-icon-copied" : ""}`}
                          onClick={() => void handleCopySha(diff.sha256)}
                          title={`Copy full SHA-256: ${diff.sha256}`}
                        >
                          {isCopied ? (
                            <Check size={12} strokeWidth={1.8} />
                          ) : (
                            <Copy size={12} strokeWidth={1.6} />
                          )}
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
          <div
            className={
              terminalLines.length === 0
                ? "wb-empty-state"
                : "terminal-view mono"
            }
          >
            {terminalLines.length === 0 ? (
              <>
                <Terminal size={20} strokeWidth={1.5} className="wb-empty-icon" />
                <div className="wb-empty-title">No terminal output</div>
                <div className="wb-empty-sub">
                  Stdout and stderr from sandboxed commands appear here.
                </div>
              </>
            ) : (
              terminalLines.map((line, idx) => (
                <div key={idx} className="terminal-line">
                  <span className="terminal-lineno tabular">{idx + 1}</span>
                  <span className="terminal-text">{line}</span>
                </div>
              ))
            )}
          </div>
        )}

        {activeTab === "browser" && (
          <div className={screenshot ? "browser-view" : "wb-empty-state"}>
            {screenshot ? (
              <>
                <div className="browser-header">
                  <div className="browser-header-title">
                    <Globe size={13} strokeWidth={1.6} aria-hidden="true" />
                    <span>Live browser capture</span>
                  </div>
                  <button
                    type="button"
                    className="browser-open-btn"
                    onClick={() =>
                      openImageFullSize(normalizeImageSrc(screenshot))
                    }
                    title="Open screenshot full size in a new window"
                  >
                    <span>Open full size</span>
                    <ExternalLink size={11} strokeWidth={1.6} aria-hidden="true" />
                  </button>
                </div>
                <div className="browser-frame">
                  <img
                    src={normalizeImageSrc(screenshot)}
                    alt="Live browser screenshot"
                    className="browser-screenshot"
                  />
                </div>
              </>
            ) : (
              <>
                <Globe size={20} strokeWidth={1.5} className="wb-empty-icon" />
                <div className="wb-empty-title">No browser capture</div>
                <div className="wb-empty-sub">
                  Screenshots emitted by browser tools appear here live.
                </div>
              </>
            )}
          </div>
        )}

        {activeTab === "tape" && (
          <div className="tape-view">
            <div className="tape-toolbar">
              {tape ? (
                <div
                  className={`tape-chain-status ${
                    tape.chain_valid ? "tape-valid" : "tape-tampered"
                  }`}
                >
                  {tape.chain_valid ? (
                    <ShieldCheck size={14} strokeWidth={1.6} aria-hidden="true" />
                  ) : (
                    <ShieldAlert size={14} strokeWidth={1.6} aria-hidden="true" />
                  )}
                  <span className="tabular">
                    {tape.chain_valid ? "Verified" : "Tampered"} ·{" "}
                    {tape.verified_count}
                  </span>
                </div>
              ) : (
                <span className="tape-chain-status tape-pending">
                  {tapeLoading ? "Verifying…" : "No tape loaded"}
                </span>
              )}
              <button
                type="button"
                className="icon-btn-subtle"
                disabled={!botId || tapeLoading}
                onClick={onRefreshTape}
                title="Refresh and verify audit tape"
                aria-label="Refresh audit tape"
              >
                <RefreshCw
                  size={13}
                  strokeWidth={1.6}
                  className={tapeLoading ? "spin-icon" : undefined}
                />
              </button>
            </div>

            {tapeError && (
              <div className="tape-error-banner mono">{tapeError}</div>
            )}

            {reversedTapeEvents.length === 0 ? (
              <div className="wb-empty-state">
                <ScrollText
                  size={20}
                  strokeWidth={1.5}
                  className="wb-empty-icon"
                />
                <div className="wb-empty-title">No audit tape events</div>
                <div className="wb-empty-sub">
                  Hash-chained audit records appear here as actions execute.
                </div>
              </div>
            ) : (
              <div className="tape-events-list">
                {reversedTapeEvents.map((event) => (
                  <TapeEventRow
                    key={`${event.seq}-${event.event_hash}`}
                    event={event}
                  />
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </aside>
  );
}
