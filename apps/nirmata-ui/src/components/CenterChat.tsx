import { Fragment, useEffect, useRef, useState } from "react";
import type {
  BotSessionResponse,
  BotSummary,
  HandoffRequest,
  MorningReport,
} from "../types";
import { copyToClipboard, formatDisplayPath, generateUuid } from "../utils";
import { ApprovalCard } from "./ApprovalCard";
import { ToolCardView } from "./ToolCardView";

interface CenterChatProps {
  bot: BotSummary | null;
  bots: BotSummary[];
  session: BotSessionResponse | null;
  sending: boolean;
  resolvingToken: string | null;
  resettingBotId: string | null;
  runningOvernight: boolean;
  dispatchingHandoff: boolean;
  morningReport: MorningReport | null;
  handoffResult: HandoffRequest | null;
  errorMessage: string | null;
  onDismissError: () => void;
  onDismissMorningReport: () => void;
  onDismissHandoffResult: () => void;
  onSendMessage: (message: string) => void;
  onApprove: (tokenId: string) => void;
  onDeny: (tokenId: string) => void;
  onResetBot: (botId: string) => void;
  onRunOvernight: (botId: string, tasks: string[]) => Promise<void>;
  onDispatchHandoff: (req: HandoffRequest) => Promise<void>;
}

function stripOuterCodeFence(raw: string): string {
  const trimmed = raw.trim();
  const match = trimmed.match(/^```(?:[a-zA-Z0-9_-]+)?\s*\r?\n([\s\S]*?)\r?\n?```$/);
  return match ? match[1].trim() : trimmed;
}

function isEmptyJsonContinuation(content: string): boolean {
  const inner = stripOuterCodeFence(content);
  if (!inner) return true;
  if (inner === "{}") return true;
  try {
    const parsed: unknown = JSON.parse(inner);
    if (
      parsed !== null &&
      typeof parsed === "object" &&
      !Array.isArray(parsed) &&
      Object.keys(parsed as Record<string, unknown>).length === 0
    ) {
      return true;
    }
  } catch {
    return false;
  }
  return false;
}

function isRawToolCallJson(content: string): boolean {
  const inner = stripOuterCodeFence(content);
  if (!inner) return true;
  try {
    const parsed: unknown = JSON.parse(inner);
    const isToolCallObj = (val: unknown): boolean => {
      if (!val || typeof val !== "object" || Array.isArray(val)) return false;
      const obj = val as Record<string, unknown>;
      if (typeof obj.name === "string" && ("arguments" in obj || "parameters" in obj)) {
        return true;
      }
      if (
        obj.function &&
        typeof obj.function === "object" &&
        typeof (obj.function as Record<string, unknown>).name === "string"
      ) {
        return true;
      }
      if (Array.isArray(obj.tool_calls)) {
        return true;
      }
      return false;
    };
    if (isToolCallObj(parsed)) return true;
    if (Array.isArray(parsed) && parsed.length > 0 && parsed.every(isToolCallObj)) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

function renderInlineCode(text: string, keyPrefix: string) {
  const parts = text.split(/(`[^`\n]+`)/g);
  return parts.map((part, idx) => {
    if (part.startsWith("`") && part.endsWith("`") && part.length >= 2) {
      return (
        <code key={`${keyPrefix}-c-${idx}`} className="chat-inline-code mono">
          {part.slice(1, -1)}
        </code>
      );
    }
    return <Fragment key={`${keyPrefix}-t-${idx}`}>{part}</Fragment>;
  });
}

function FormattedMessageContent({ content }: { content: string }) {
  const fenceRegex = /```([a-zA-Z0-9_+-]*)\r?\n([\s\S]*?)```/g;
  const blocks: Array<
    | { kind: "text"; value: string }
    | { kind: "code"; lang: string; value: string }
  > = [];

  let lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = fenceRegex.exec(content)) !== null) {
    if (match.index > lastIndex) {
      blocks.push({ kind: "text", value: content.slice(lastIndex, match.index) });
    }
    blocks.push({
      kind: "code",
      lang: match[1] ?? "",
      value: match[2].replace(/\r?\n$/, ""),
    });
    lastIndex = match.index + match[0].length;
  }
  if (lastIndex < content.length) {
    blocks.push({ kind: "text", value: content.slice(lastIndex) });
  }

  return (
    <div className="msg-content">
      {blocks.map((block, idx) => {
        if (block.kind === "code") {
          return (
            <div key={`b-${idx}`} className="chat-code-wrapper">
              {block.lang && (
                <div className="chat-code-lang mono">{block.lang}</div>
              )}
              <pre className="chat-code-block mono">
                <code>{block.value}</code>
              </pre>
            </div>
          );
        }
        return (
          <div key={`b-${idx}`} className="chat-text-segment">
            {renderInlineCode(block.value, `b-${idx}`)}
          </div>
        );
      })}
    </div>
  );
}

export function CenterChat({
  bot,
  bots,
  session,
  sending,
  resolvingToken,
  resettingBotId,
  runningOvernight,
  dispatchingHandoff,
  morningReport,
  handoffResult,
  errorMessage,
  onDismissError,
  onDismissMorningReport,
  onDismissHandoffResult,
  onSendMessage,
  onApprove,
  onDeny,
  onResetBot,
  onRunOvernight,
  onDispatchHandoff,
}: CenterChatProps) {
  const [input, setInput] = useState("");
  const [activeDrawer, setActiveDrawer] = useState<"none" | "overnight" | "handoff">("none");
  const [overnightTasksText, setOvernightTasksText] = useState("");
  const [handoffTarget, setHandoffTarget] = useState("");
  const [handoffAssignment, setHandoffAssignment] = useState("");
  const [handoffAllowedPaths, setHandoffAllowedPaths] = useState("");
  const [handoffToolScope, setHandoffToolScope] = useState("");
  const [copiedHash, setCopiedHash] = useState<string | null>(null);

  const scrollRef = useRef<HTMLDivElement | null>(null);

  const messages = session?.messages ?? [];
  const toolCards = session?.tool_cards ?? [];
  const pendingApprovals = session?.pending_approvals ?? [];
  const status = session?.status ?? bot?.status ?? "idle";

  const isKilled = status === "killed";
  const isWaitingApproval = status === "waiting_approval" || pendingApprovals.length > 0;
  const inputDisabled = !bot || isKilled || isWaitingApproval || sending;
  const isResetting = bot !== null && resettingBotId === bot.id;

  const workerBots = bots.filter((b) => bot && b.id !== bot.id && b.role === "worker");
  const delegateCandidates =
    workerBots.length > 0 ? workerBots : bots.filter((b) => bot && b.id !== bot.id);

  useEffect(() => {
    setActiveDrawer("none");
  }, [bot?.id]);

  useEffect(() => {
    if (
      delegateCandidates.length > 0 &&
      !delegateCandidates.some((b) => b.id === handoffTarget)
    ) {
      setHandoffTarget(delegateCandidates[0].id);
    }
  }, [delegateCandidates, handoffTarget]);

  useEffect(() => {
    const el = scrollRef.current;
    if (el) {
      el.scrollTop = el.scrollHeight;
    }
  }, [
    messages.length,
    toolCards.length,
    pendingApprovals.length,
    morningReport,
    handoffResult,
    bot?.id,
  ]);

  const handleCopySha = async (sha: string) => {
    const ok = await copyToClipboard(sha);
    if (ok) {
      setCopiedHash(sha);
      window.setTimeout(() => {
        setCopiedHash((prev) => (prev === sha ? null : prev));
      }, 1500);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = input.trim();
    if (!trimmed || inputDisabled) {
      return;
    }
    setInput("");
    onSendMessage(trimmed);
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      const trimmed = input.trim();
      if (trimmed && !inputDisabled) {
        setInput("");
        onSendMessage(trimmed);
      }
    }
  };

  const handleOvernightSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!bot || runningOvernight) return;
    const tasks = overnightTasksText
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);
    if (tasks.length === 0) return;
    await onRunOvernight(bot.id, tasks);
    setOvernightTasksText("");
    setActiveDrawer("none");
  };

  const handleHandoffSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!bot || dispatchingHandoff) return;
    const assignment = handoffAssignment.trim();
    if (!handoffTarget || !assignment) return;

    const allowedPaths = handoffAllowedPaths
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const toolScope = handoffToolScope
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    const req: HandoffRequest = {
      handoff_id: generateUuid(),
      parent_session_id: generateUuid(),
      from_bot: bot.id,
      to_bot: handoffTarget,
      assignment,
      allowed_paths: allowedPaths,
      tool_scope: toolScope,
      claims_to_verify: [],
      result: null,
    };

    await onDispatchHandoff(req);
    setHandoffAssignment("");
    setActiveDrawer("none");
  };

  return (
    <main className="col-center">
      <div className="chat-header">
        {bot ? (
          <>
            <div className="chat-header-left">
              <h1 className="chat-bot-name">{bot.name}</h1>
              {bot.role === "lead" && <span className="lead-badge">LEAD</span>}
              <span className="profile-badge mono">{bot.profile}</span>
            </div>
            <div className="chat-header-right">
              <div className="chat-header-actions">
                <button
                  type="button"
                  className={`btn-xs ${isKilled ? "btn-revive-inline" : "btn-neutral"}`}
                  disabled={isResetting || sending}
                  onClick={() => onResetBot(bot.id)}
                  title={
                    isKilled
                      ? `Revive ${bot.name} back to idle (POST /api/bots/${bot.id}/reset)`
                      : `Reset session for ${bot.name} (POST /api/bots/${bot.id}/reset)`
                  }
                >
                  {isResetting ? "Resetting…" : isKilled ? "Revive" : "Reset"}
                </button>
                <button
                  type="button"
                  className={`btn-xs ${activeDrawer === "overnight" ? "btn-active-drawer" : "btn-neutral"}`}
                  disabled={isKilled || runningOvernight}
                  onClick={() =>
                    setActiveDrawer((prev) => (prev === "overnight" ? "none" : "overnight"))
                  }
                  title="Run autonomous overnight batch (POST /api/bots/{id}/overnight)"
                >
                  {runningOvernight ? "Overnight…" : "Overnight"}
                </button>
                {bot.role === "lead" && (
                  <button
                    type="button"
                    className={`btn-xs ${activeDrawer === "handoff" ? "btn-active-drawer" : "btn-neutral"}`}
                    disabled={isKilled || dispatchingHandoff || delegateCandidates.length === 0}
                    onClick={() =>
                      setActiveDrawer((prev) => (prev === "handoff" ? "none" : "handoff"))
                    }
                    title="Dispatch 1-hop scoped handoff to a worker bot (POST /api/handoffs)"
                  >
                    {dispatchingHandoff ? "Delegating…" : "Delegate Handoff"}
                  </button>
                )}
              </div>
              <div className="chat-status-indicator">
                <span className={`status-dot status-${status}`} />
                <span className="mono status-label-lg">{status}</span>
              </div>
            </div>
          </>
        ) : (
          <div className="chat-header-left">
            <h1 className="chat-bot-name">No Bot Selected</h1>
          </div>
        )}
      </div>

      {bot && activeDrawer === "overnight" && (
        <form className="inline-drawer" onSubmit={(e) => void handleOvernightSubmit(e)}>
          <div className="inline-drawer-header">
            <span className="panel-title">OVERNIGHT AUTONOMOUS RUN</span>
            <button
              type="button"
              className="btn-xs btn-ghost"
              onClick={() => setActiveDrawer("none")}
            >
              Close
            </button>
          </div>
          <p className="inline-drawer-hint">
            Enter one task prompt per line. Reversible reads and in-workspace writes proceed
            automatically; any destructive or external action pauses and holds for approval.
          </p>
          <textarea
            id="overnight-tasks-input"
            name="overnightTasks"
            className="drawer-textarea mono"
            rows={3}
            value={overnightTasksText}
            onChange={(e) => setOvernightTasksText(e.target.value)}
            placeholder={"Summarize workspace README.md\nUpdate docs/notes.md with current status"}
            disabled={runningOvernight}
          />
          <div className="inline-drawer-footer">
            <button
              type="submit"
              className="btn-xs btn-primary-sm"
              disabled={runningOvernight || !overnightTasksText.trim()}
            >
              {runningOvernight ? "Running Overnight…" : "Run Overnight Batch"}
            </button>
          </div>
        </form>
      )}

      {bot && bot.role === "lead" && activeDrawer === "handoff" && (
        <form className="inline-drawer" onSubmit={(e) => void handleHandoffSubmit(e)}>
          <div className="inline-drawer-header">
            <span className="panel-title">DELEGATE 1-HOP HANDOFF</span>
            <button
              type="button"
              className="btn-xs btn-ghost"
              onClick={() => setActiveDrawer("none")}
            >
              Close
            </button>
          </div>
          <div className="drawer-grid">
            <label className="drawer-field">
              <span className="drawer-label">TARGET WORKER BOT</span>
              <select
                id="handoff-target-select"
                name="toBot"
                className="drawer-select mono"
                value={handoffTarget}
                onChange={(e) => setHandoffTarget(e.target.value)}
                disabled={dispatchingHandoff}
              >
                {delegateCandidates.map((candidate) => (
                  <option key={candidate.id} value={candidate.id}>
                    {candidate.name} ({candidate.id}) — {candidate.profile}
                  </option>
                ))}
              </select>
            </label>
            <label className="drawer-field">
              <span className="drawer-label">ALLOWED PATHS (OPTIONAL, COMMA-SEPARATED)</span>
              <input
                id="handoff-paths-input"
                name="allowedPaths"
                type="text"
                className="drawer-input mono"
                value={handoffAllowedPaths}
                onChange={(e) => setHandoffAllowedPaths(e.target.value)}
                placeholder="e.g. src/lib.rs, README.md (no wildcards)"
                disabled={dispatchingHandoff}
              />
            </label>
            <label className="drawer-field">
              <span className="drawer-label">TOOL SCOPE (OPTIONAL, COMMA-SEPARATED)</span>
              <input
                id="handoff-tools-input"
                name="toolScope"
                type="text"
                className="drawer-input mono"
                value={handoffToolScope}
                onChange={(e) => setHandoffToolScope(e.target.value)}
                placeholder="e.g. file_read, file_write"
                disabled={dispatchingHandoff}
              />
            </label>
          </div>
          <label className="drawer-field">
            <span className="drawer-label">ASSIGNMENT</span>
            <textarea
              id="handoff-assignment-input"
              name="assignment"
              className="drawer-textarea"
              rows={2}
              value={handoffAssignment}
              onChange={(e) => setHandoffAssignment(e.target.value)}
              placeholder="Describe the concrete task for the worker bot…"
              disabled={dispatchingHandoff}
            />
          </label>
          <div className="inline-drawer-footer">
            <button
              type="submit"
              className="btn-xs btn-primary-sm"
              disabled={dispatchingHandoff || !handoffTarget || !handoffAssignment.trim()}
            >
              {dispatchingHandoff ? "Dispatching…" : "Dispatch Handoff"}
            </button>
          </div>
        </form>
      )}

      {errorMessage && (
        <div className="error-banner" role="alert">
          <span className="mono">{errorMessage}</span>
          <button
            type="button"
            className="btn-xs btn-ghost"
            onClick={onDismissError}
          >
            Dismiss
          </button>
        </div>
      )}

      {isKilled && (
        <div className="killed-banner">
          <span>
            Bot has been terminated by kill switch. Further prompts and tool
            executions are blocked.
          </span>
          {bot && (
            <button
              type="button"
              className="btn-xs btn-revive-inline"
              disabled={isResetting}
              onClick={() => onResetBot(bot.id)}
            >
              {isResetting ? "Reviving…" : "Revive Bot"}
            </button>
          )}
        </div>
      )}

      <div className="chat-transcript" ref={scrollRef}>
        {!bot ? (
          <div className="transcript-empty">
            Select a bot from the left roster to start a session.
          </div>
        ) : (
          <>
            {messages.length === 0 &&
              toolCards.length === 0 &&
              pendingApprovals.length === 0 &&
              !morningReport &&
              !handoffResult && (
                <div className="transcript-empty">
                  Session ready for <strong>{bot.name}</strong> ({bot.model}).
                  Send a prompt below.
                </div>
              )}

            {messages.map((msg, idx) => {
              if (msg.role === "tool") {
                return null;
              }
              const rawContent = msg.content ?? "";
              const trimmedContent = rawContent.trim();
              const hasToolCalls = Boolean(msg.tool_calls && msg.tool_calls.length > 0);

              if (msg.role === "assistant" && !hasToolCalls && isEmptyJsonContinuation(trimmedContent)) {
                return null;
              }

              const suppressRawJsonText =
                msg.role === "assistant" &&
                hasToolCalls &&
                (trimmedContent.length === 0 ||
                  isEmptyJsonContinuation(trimmedContent) ||
                  isRawToolCallJson(trimmedContent));

              const showText = trimmedContent.length > 0 && !suppressRawJsonText;

              if (!showText && !hasToolCalls) {
                return null;
              }

              if (!showText && hasToolCalls) {
                return (
                  <div key={`${idx}-tool-pill`} className="msg-tool-pill mono">
                    <span className="tool-pill-dot" aria-hidden="true" />
                    <span>
                      Proposed tool call
                      {msg.tool_calls!.length === 1 ? "" : "s"}:{" "}
                      <strong>
                        {msg.tool_calls!.map((tc) => tc.function.name).join(", ")}
                      </strong>
                    </span>
                  </div>
                );
              }

              return (
                <article
                  key={`${idx}-${msg.role}`}
                  className={`msg-bubble msg-${msg.role}`}
                >
                  <div className="msg-meta">
                    <span className="msg-role mono">
                      {msg.role === "user"
                        ? "OPERATOR"
                        : msg.role === "assistant"
                          ? bot.name.toUpperCase()
                          : msg.role.toUpperCase()}
                    </span>
                  </div>
                  <FormattedMessageContent content={rawContent} />
                  {hasToolCalls && (
                    <div className="msg-tool-calls mono">
                      Proposed tool call
                      {msg.tool_calls!.length === 1 ? "" : "s"}:{" "}
                      {msg.tool_calls!.map((tc) => tc.function.name).join(", ")}
                    </div>
                  )}
                </article>
              );
            })}

            {toolCards.length > 0 && (
              <div className="tool-cards-stream">
                {toolCards.map((card) => (
                  <ToolCardView key={card.id} card={card} />
                ))}
              </div>
            )}

            {pendingApprovals.length > 0 && (
              <div className="approvals-stream">
                {pendingApprovals.map((approval) => (
                  <ApprovalCard
                    key={approval.token_id}
                    approval={approval}
                    resolvingToken={resolvingToken}
                    onApprove={onApprove}
                    onDeny={onDeny}
                  />
                ))}
              </div>
            )}

            {morningReport && morningReport.bot_id === bot.id && (
              <section className="morning-report-card" aria-label="Overnight Morning Report">
                <div className="report-header">
                  <div className="report-title-group">
                    <span className="report-badge">MORNING REPORT</span>
                    <span className={`tool-status-badge status-pill-${morningReport.final_status === "idle" ? "completed" : "needs_approval"}`}>
                      {morningReport.final_status}
                    </span>
                    <span className="report-meta mono">
                      tape seq {morningReport.tape_range.start_seq}..{morningReport.tape_range.end_seq}
                    </span>
                  </div>
                  <button
                    type="button"
                    className="btn-xs btn-ghost"
                    onClick={onDismissMorningReport}
                  >
                    Dismiss
                  </button>
                </div>

                {morningReport.completed_tasks.length > 0 && (
                  <div className="report-section">
                    <div className="tool-section-label">
                      COMPLETED TASKS ({morningReport.completed_tasks.length})
                    </div>
                    <div className="report-list">
                      {morningReport.completed_tasks.map((task, idx) => (
                        <div key={idx} className="report-task-item">
                          <div className="report-task-prompt">
                            <strong>{task.prompt}</strong>{" "}
                            <span className="mono text-muted">({task.steps} steps)</span>
                          </div>
                          {task.reply && (
                            <div className="report-task-reply">{task.reply}</div>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {morningReport.held_actions.length > 0 && (
                  <div className="report-section">
                    <div className="tool-section-label">
                      HELD FOR APPROVAL ({morningReport.held_actions.length})
                    </div>
                    <div className="report-list">
                      {morningReport.held_actions.map((held) => (
                        <div key={held.token_id} className="report-held-item mono">
                          <strong>{held.tool_name}</strong> — {held.reason}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {morningReport.failures.length > 0 && (
                  <div className="report-section">
                    <div className="tool-section-label">
                      FAILURES / HALTS ({morningReport.failures.length})
                    </div>
                    <div className="report-list">
                      {morningReport.failures.map((f, idx) => (
                        <div key={idx} className="report-failure-item mono">
                          {f}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {morningReport.changed_files.length > 0 && (
                  <div className="report-section">
                    <div className="tool-section-label">
                      CHANGED FILES ({morningReport.changed_files.length})
                    </div>
                    <div className="changed-files-list">
                      {morningReport.changed_files.map((file) => {
                        const isCopied = copiedHash === file.sha256;
                        return (
                          <div key={`${file.path}:${file.sha256}`} className="changed-file-row">
                            <span className="changed-file-path mono" title={file.path}>
                              {formatDisplayPath(file.path)}
                            </span>
                            <div className="changed-file-hash-group">
                              <span className="changed-file-hash mono" title={file.sha256}>
                                {file.sha256.slice(0, 16)}…
                              </span>
                              <button
                                type="button"
                                className={`copy-hash-btn ${isCopied ? "copy-hash-copied" : ""}`}
                                onClick={() => void handleCopySha(file.sha256)}
                              >
                                {isCopied ? "Copied" : "Copy SHA-256"}
                              </button>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}
              </section>
            )}

            {handoffResult && handoffResult.from_bot === bot.id && (
              <section className="handoff-result-card" aria-label="Handoff Verification Result">
                <div className="report-header">
                  <div className="report-title-group">
                    <span className="lead-badge">HANDOFF</span>
                    <span className="mono">
                      {handoffResult.from_bot} → {handoffResult.to_bot}
                    </span>
                    {handoffResult.result && (
                      <span
                        className={`tool-status-badge status-pill-${
                          handoffResult.result.status === "verified"
                            ? "completed"
                            : handoffResult.result.status === "denied" ||
                                handoffResult.result.status === "failed"
                              ? "error"
                              : "running"
                        }`}
                      >
                        {handoffResult.result.status}
                      </span>
                    )}
                  </div>
                  <button
                    type="button"
                    className="btn-xs btn-ghost"
                    onClick={onDismissHandoffResult}
                  >
                    Dismiss
                  </button>
                </div>
                <div className="report-task-prompt">{handoffResult.assignment}</div>
                {handoffResult.result && (
                  <>
                    <div className="report-task-reply">{handoffResult.result.summary}</div>
                    {handoffResult.result.evidence_tape_ref && (
                      <div className="report-meta mono">
                        evidence: {handoffResult.result.evidence_tape_ref}
                      </div>
                    )}
                    {handoffResult.result.changed_paths.length > 0 && (
                      <div className="changed-files-list">
                        {handoffResult.result.changed_paths.map((file) => {
                          const isCopied = copiedHash === file.sha256;
                          return (
                            <div key={`${file.path}:${file.sha256}`} className="changed-file-row">
                              <span className="changed-file-path mono" title={file.path}>
                                {formatDisplayPath(file.path)}
                              </span>
                              <div className="changed-file-hash-group">
                                <span className="changed-file-hash mono" title={file.sha256}>
                                  {file.sha256.slice(0, 16)}…
                                </span>
                                <button
                                  type="button"
                                  className={`copy-hash-btn ${isCopied ? "copy-hash-copied" : ""}`}
                                  onClick={() => void handleCopySha(file.sha256)}
                                >
                                  {isCopied ? "Copied" : "Copy SHA-256"}
                                </button>
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </>
                )}
              </section>
            )}

            {(sending || runningOvernight || dispatchingHandoff) && (
              <div className="working-indicator mono">
                <span className="status-dot status-working" />
                {runningOvernight
                  ? "Running autonomous overnight batch…"
                  : dispatchingHandoff
                    ? "Executing scoped 1-hop handoff…"
                    : "Running turn on local model…"}
              </div>
            )}
          </>
        )}
      </div>

      <form className="chat-composer" onSubmit={handleSubmit}>
        <textarea
          id="chat-composer"
          name="message"
          className="composer-input"
          rows={2}
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={handleKeyDown}
          disabled={inputDisabled}
          placeholder={
            !bot
              ? "Select a bot to begin…"
              : isKilled
                ? "Bot is killed — click Revive to resume"
                : isWaitingApproval
                  ? "Resolve pending inline approval above before sending a new prompt…"
                  : `Message ${bot.name}… (Enter to send, Shift+Enter for newline)`
          }
        />
        <button type="submit" className="composer-send" disabled={inputDisabled || !input.trim()}>
          {sending ? "Sending…" : "Send"}
        </button>
      </form>
    </main>
  );
}
