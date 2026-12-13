import { useState } from "react";
import type { WorkbenchState } from "../types";

interface RightWorkbenchProps {
  workbench: WorkbenchState | null;
}

type WorkbenchTab = "diffs" | "terminal" | "browser";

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

export function RightWorkbench({ workbench }: RightWorkbenchProps) {
  const [activeTab, setActiveTab] = useState<WorkbenchTab>("diffs");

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
          onClick={() => setActiveTab("diffs")}
        >
          File Diffs <span className="tab-count mono">{diffs.length}</span>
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
      </div>

      <div className="workbench-content">
        {activeTab === "diffs" && (
          <div className="diffs-list">
            {diffs.length === 0 ? (
              <div className="empty-state">
                No modified files recorded in this session yet.
              </div>
            ) : (
              diffs.map((diff) => (
                <article key={diff.path} className="diff-card">
                  <div className="diff-card-header">
                    <span className="diff-path mono" title={diff.path}>
                      {diff.path}
                    </span>
                    <span className="diff-hash mono" title={diff.sha256}>
                      sha256:{diff.sha256.slice(0, 12)}
                    </span>
                  </div>
                  <pre className="diff-preview mono">
                    {diff.preview || "(empty file)"}
                  </pre>
                </article>
              ))
            )}
          </div>
        )}

        {activeTab === "terminal" && (
          <div className="terminal-view mono">
            {terminalLines.length === 0 ? (
              <div className="empty-state">No terminal output captured yet.</div>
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
          <div className="browser-view">
            {screenshot ? (
              <img
                src={normalizeImageSrc(screenshot)}
                alt="Live browser screenshot"
                className="browser-screenshot"
              />
            ) : (
              <div className="browser-placeholder">
                <div className="placeholder-title">No Browser Capture</div>
                <div className="placeholder-sub">
                  Screenshots emitted by browser tools will appear here live.
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </aside>
  );
}
