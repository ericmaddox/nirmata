import { useEffect, useState } from "react";
import {
  ArrowUpRight,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Database,
  ExternalLink,
  FileDiff,
  Globe,
  Layers,
  RefreshCw,
  ScrollText,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  X,
} from "lucide-react";
import type {
  BotMemoryResponse,
  BotTapeResponse,
  MemoryEntry,
  MemoryKind,
  MemorySearchHit,
  MemorySearchResponse,
  TapeEvent,
  WorkbenchState,
} from "../types";
import { copyToClipboard, formatDisplayPath } from "../utils";

interface RightWorkbenchProps {
  botId: string | null;
  workbench: WorkbenchState | null;
  tape: BotTapeResponse | null;
  tapeLoading: boolean;
  tapeError: string | null;
  memory: BotMemoryResponse | null;
  memoryLoading: boolean;
  memoryError: string | null;
  onRefreshTape: () => void;
  onRefreshMemory: () => void;
  onSearchMemory: (
    botId: string,
    query: string,
    kind?: MemoryKind,
    limit?: number,
  ) => Promise<MemorySearchResponse>;
  onPromoteMemory: (botId: string, entryId: string) => Promise<void>;
  onDeleteMemory: (botId: string, entryId: string) => Promise<void>;
}

type WorkbenchTab = "diffs" | "terminal" | "browser" | "memory" | "tape";
type MemoryKindFilter = "all" | MemoryKind;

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

function formatProvenance(entry: MemoryEntry): string {
  const parts: string[] = [];
  if (entry.provenance.kind) {
    parts.push(entry.provenance.kind);
  }
  if (entry.provenance.tool) {
    parts.push(entry.provenance.tool);
  }
  if (entry.provenance.tape_seq !== undefined) {
    parts.push(`tape #${entry.provenance.tape_seq}`);
  }
  if (entry.provenance.handoff_id) {
    parts.push(`handoff ${entry.provenance.handoff_id.slice(0, 8)}`);
  }
  return parts.join(" · ");
}

function MemoryEntryCard({
  entry,
  score,
  mutating,
  onPromote,
  onDelete,
}: {
  entry: MemoryEntry;
  score?: number;
  mutating: boolean;
  onPromote: (entryId: string) => void;
  onDelete: (entryId: string) => void;
}) {
  const isUntrusted = entry.trust === "untrusted";
  const provenanceLabel = formatProvenance(entry);

  return (
    <article
      className={`memory-card ${isUntrusted ? "memory-card-untrusted" : ""}`}
    >
      <div className="memory-card-header">
        <div className="memory-card-badges">
          <span
            className={
              isUntrusted ? "memory-pill-untrusted" : "memory-pill-promoted"
            }
            title={
              isUntrusted
                ? "Untrusted memory quarantined from FTS5 search to prevent prompt injection until promoted"
                : "Promoted memory indexed in SQLite FTS5"
            }
          >
            <span
              className={`memory-pill-dot ${
                isUntrusted ? "memory-dot-amber" : "memory-dot-emerald"
              }`}
              aria-hidden="true"
            />
            <span>{isUntrusted ? "Untrusted" : "Promoted"}</span>
          </span>
          <span className="memory-kind-tag mono">{entry.kind}</span>
          {score !== undefined && (
            <span
              className="memory-score-badge mono tabular"
              title="FTS5 relevance score"
            >
              {score.toFixed(2)}
            </span>
          )}
        </div>
        <div className="memory-card-actions">
          {isUntrusted && (
            <button
              type="button"
              className="memory-promote-btn"
              disabled={mutating}
              onClick={() => onPromote(entry.id)}
              title="Promote untrusted memory into indexed FTS5 recall"
              aria-label={`Promote memory entry ${entry.id}`}
            >
              <ArrowUpRight size={12} strokeWidth={1.7} aria-hidden="true" />
              <span>Promote</span>
            </button>
          )}
          <button
            type="button"
            className="memory-delete-btn"
            disabled={mutating}
            onClick={() => onDelete(entry.id)}
            title="Delete memory entry"
            aria-label={`Delete memory entry ${entry.id}`}
          >
            <Trash2 size={12} strokeWidth={1.6} aria-hidden="true" />
          </button>
        </div>
      </div>

      <div className="memory-content">{entry.content}</div>

      <div className="memory-meta">
        <span className="memory-meta-left mono">
          {provenanceLabel || "recorded"}
        </span>
        <span
          className="memory-meta-time mono tabular"
          title={entry.created_at}
        >
          {formatTapeTimestamp(entry.created_at)}
        </span>
      </div>

      {entry.tags.length > 0 && (
        <div className="memory-tags mono">
          {entry.tags.map((tag) => (
            <span key={tag} className="memory-tag">
              #{tag}
            </span>
          ))}
        </div>
      )}
    </article>
  );
}

export function RightWorkbench({
  botId,
  workbench,
  tape,
  tapeLoading,
  tapeError,
  memory,
  memoryLoading,
  memoryError,
  onRefreshTape,
  onRefreshMemory,
  onSearchMemory,
  onPromoteMemory,
  onDeleteMemory,
}: RightWorkbenchProps) {
  const [activeTab, setActiveTab] = useState<WorkbenchTab>("diffs");
  const [copiedHash, setCopiedHash] = useState<string | null>(null);
  const [memoryQuery, setMemoryQuery] = useState("");
  const [memoryKindFilter, setMemoryKindFilter] =
    useState<MemoryKindFilter>("all");
  const [searchHits, setSearchHits] = useState<MemorySearchHit[] | null>(null);
  const [searchingMemory, setSearchingMemory] = useState(false);
  const [memoryActionError, setMemoryActionError] = useState<string | null>(
    null,
  );
  const [mutatingMemoryId, setMutatingMemoryId] = useState<string | null>(null);
  const [searchVersion, setSearchVersion] = useState(0);

  // Reset search input & transient results when switching bots.
  useEffect(() => {
    setMemoryQuery("");
    setSearchHits(null);
    setMemoryActionError(null);
  }, [botId]);

  const trimmedQuery = memoryQuery.trim();

  // Execute FTS5 search against promoted entries whenever query or kind filter changes.
  useEffect(() => {
    if (!botId || !trimmedQuery) {
      setSearchHits(null);
      setSearchingMemory(false);
      return;
    }

    let cancelled = false;
    setSearchingMemory(true);
    setMemoryActionError(null);

    const timer = window.setTimeout(() => {
      const kindParam =
        memoryKindFilter === "all" ? undefined : memoryKindFilter;
      void onSearchMemory(botId, trimmedQuery, kindParam, 20)
        .then((res) => {
          if (!cancelled) {
            setSearchHits(res.hits);
          }
        })
        .catch((err) => {
          if (!cancelled) {
            setSearchHits([]);
            setMemoryActionError(
              `Memory search failed: ${err instanceof Error ? err.message : String(err)}`,
            );
          }
        })
        .finally(() => {
          if (!cancelled) {
            setSearchingMemory(false);
          }
        });
    }, 180);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [botId, trimmedQuery, memoryKindFilter, onSearchMemory, searchVersion]);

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
  const memoryEntries = memory?.entries ?? [];
  const promotedCount = memory?.promoted_count ?? 0;
  const untrustedCount = memory?.untrusted_count ?? 0;
  const filteredMemoryEntries = [...memoryEntries]
    .reverse()
    .filter((entry) =>
      memoryKindFilter === "all" ? true : entry.kind === memoryKindFilter,
    );

  const handlePromoteEntry = async (entryId: string) => {
    if (!botId) return;
    setMutatingMemoryId(entryId);
    setMemoryActionError(null);
    try {
      await onPromoteMemory(botId, entryId);
      if (trimmedQuery) {
        setSearchVersion((v) => v + 1);
      }
    } catch (err) {
      setMemoryActionError(
        `Failed to promote memory: ${err instanceof Error ? err.message : String(err)}`,
      );
    } finally {
      setMutatingMemoryId(null);
    }
  };

  const handleDeleteEntry = async (entryId: string) => {
    if (!botId) return;
    setMutatingMemoryId(entryId);
    setMemoryActionError(null);
    try {
      await onDeleteMemory(botId, entryId);
      if (trimmedQuery) {
        setSearchVersion((v) => v + 1);
      }
    } catch (err) {
      setMemoryActionError(
        `Failed to delete memory: ${err instanceof Error ? err.message : String(err)}`,
      );
    } finally {
      setMutatingMemoryId(null);
    }
  };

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
          aria-selected={activeTab === "memory"}
          className={`wb-tab ${activeTab === "memory" ? "wb-tab-active" : ""}`}
          title="Local Hybrid Memory (FTS5)"
          onClick={() => {
            setActiveTab("memory");
            if (botId) {
              onRefreshMemory();
            }
          }}
        >
          <span>Memory</span>
          <span className="tab-count tabular">{memoryEntries.length}</span>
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

        {activeTab === "memory" && (
          <div className="memory-view">
            <div className="memory-toolbar">
              <div className="memory-summary-meta tabular">
                <span className="memory-summary-item">
                  <span
                    className="memory-pill-dot memory-dot-emerald"
                    aria-hidden="true"
                  />
                  <span>{promotedCount} promoted</span>
                </span>
                <span className="memory-summary-sep" aria-hidden="true" />
                <span className="memory-summary-item">
                  <span
                    className="memory-pill-dot memory-dot-amber"
                    aria-hidden="true"
                  />
                  <span>{untrustedCount} untrusted</span>
                </span>
              </div>
              <button
                type="button"
                className="icon-btn-subtle"
                disabled={!botId || memoryLoading}
                onClick={() => {
                  onRefreshMemory();
                  if (trimmedQuery) {
                    setSearchVersion((v) => v + 1);
                  }
                }}
                title="Refresh local memory"
                aria-label="Refresh local memory"
              >
                <RefreshCw
                  size={13}
                  strokeWidth={1.6}
                  className={memoryLoading ? "spin-icon" : undefined}
                />
              </button>
            </div>

            <div className="memory-controls">
              <div className="memory-search-wrap">
                <Search
                  size={13}
                  strokeWidth={1.6}
                  className="memory-search-icon"
                  aria-hidden="true"
                />
                <input
                  type="text"
                  className="memory-search-input"
                  value={memoryQuery}
                  onChange={(e) => setMemoryQuery(e.target.value)}
                  placeholder="Search promoted memory (FTS5)..."
                  aria-label="Search promoted memory (FTS5)"
                  disabled={!botId}
                />
                {memoryQuery.length > 0 && (
                  <button
                    type="button"
                    className="memory-search-clear"
                    onClick={() => setMemoryQuery("")}
                    aria-label="Clear memory search"
                    title="Clear search"
                  >
                    <X size={12} strokeWidth={1.6} />
                  </button>
                )}
              </div>

              <div
                className="memory-filters"
                role="group"
                aria-label="Filter memory by kind"
              >
                {(
                  [
                    { id: "all", label: "All" },
                    { id: "semantic", label: "Semantic" },
                    { id: "episodic", label: "Episodic" },
                  ] as const
                ).map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    className={`memory-filter-btn ${
                      memoryKindFilter === item.id ? "memory-filter-active" : ""
                    }`}
                    aria-pressed={memoryKindFilter === item.id}
                    onClick={() => setMemoryKindFilter(item.id)}
                  >
                    {item.label}
                  </button>
                ))}
              </div>
            </div>

            {(memoryError || memoryActionError) && (
              <div className="tape-error-banner mono">
                {memoryActionError ?? memoryError}
              </div>
            )}

            {trimmedQuery ? (
              <div className="memory-list-wrap">
                <div className="memory-search-status tabular">
                  {searchingMemory
                    ? "Searching promoted memory…"
                    : `FTS5 · ${(searchHits ?? []).length} promoted ${
                        (searchHits ?? []).length === 1 ? "match" : "matches"
                      }`}
                </div>
                {!searchingMemory && (searchHits ?? []).length === 0 ? (
                  <div className="wb-empty-state">
                    <Search
                      size={20}
                      strokeWidth={1.5}
                      className="wb-empty-icon"
                    />
                    <div className="wb-empty-title">No promoted matches</div>
                    <div className="wb-empty-sub">
                      FTS5 search indexes promoted entries only. Promote
                      untrusted items to include them in recall.
                    </div>
                  </div>
                ) : (
                  <div className="memory-list">
                    {(searchHits ?? []).map((hit) => (
                      <MemoryEntryCard
                        key={hit.entry.id}
                        entry={hit.entry}
                        score={hit.score}
                        mutating={mutatingMemoryId === hit.entry.id}
                        onPromote={(id) => void handlePromoteEntry(id)}
                        onDelete={(id) => void handleDeleteEntry(id)}
                      />
                    ))}
                  </div>
                )}
              </div>
            ) : filteredMemoryEntries.length === 0 ? (
              <div className="wb-empty-state">
                <Database
                  size={20}
                  strokeWidth={1.5}
                  className="wb-empty-icon"
                />
                <div className="wb-empty-title">
                  {memoryEntries.length === 0
                    ? "No memories recorded"
                    : `No ${memoryKindFilter} memories`}
                </div>
                <div className="wb-empty-sub">
                  {memoryEntries.length === 0
                    ? "Semantic facts and episodic notes captured by this bot appear here."
                    : "Switch the filter to All to inspect other memory tiers."}
                </div>
              </div>
            ) : (
              <div className="memory-list-wrap">
                <div className="memory-list">
                  {filteredMemoryEntries.map((entry) => (
                    <MemoryEntryCard
                      key={entry.id}
                      entry={entry}
                      mutating={mutatingMemoryId === entry.id}
                      onPromote={(id) => void handlePromoteEntry(id)}
                      onDelete={(id) => void handleDeleteEntry(id)}
                    />
                  ))}
                </div>
              </div>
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
