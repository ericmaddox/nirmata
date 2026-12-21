import { Fragment, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowUp,
  ArrowUpRight,
  CalendarClock,
  Check,
  Copy,
  Layers,
  Loader2,
  Moon,
  OctagonX,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  X,
  Zap,
} from "lucide-react";
import type {
  ApprovalMode,
  BotMcpResponse,
  BotRulesResponse,
  BotSchedule,
  BotSessionResponse,
  BotSummary,
  CreateBotRequest,
  CreateScheduleRequest,
  DeleteScheduleResponse,
  HandoffRequest,
  MorningReport,
  OnboardingModelsResponse,
  PullModelResponse,
  PinMcpToolResponse,
  ProviderKeyResponse,
  ProviderKind,
  ProvidersStatusResponse,
  TaintState,
  UpdateBotModelRequest,
  UpdateBotModelResponse,
} from "../types";
import { copyToClipboard, formatDisplayPath, generateUuid } from "../utils";
import { ApprovalCard } from "./ApprovalCard";
import { BotAvatar } from "./BotAvatar";
import { CreateAgentDrawer } from "./CreateAgentDrawer";
import { McpDrawer } from "./McpDrawer";
import { ModelRoutingDrawer } from "./ModelRoutingDrawer";
import { RulesDrawer } from "./RulesDrawer";
import { SchedulesDrawer } from "./SchedulesDrawer";
import { ToolActivityGroup } from "./ToolActivityGroup";
import {
  buildTranscriptLayout,
  detectMalformedToolCallSummary,
  formatBotDisplayName,
  isHandoffIdInToolCards,
} from "../toolActivity";

interface CenterChatProps {
  bot: BotSummary | null;
  bots: BotSummary[];
  session: BotSessionResponse | null;
  createDrawerOpen: boolean;
  modelDrawerOpen: boolean;
  mcpDrawerOpen: boolean;
  composerDraft: { text: string; seq: number } | null;
  streamingReply: string;
  sending: boolean;
  resolvingToken: string | null;
  resettingBotId: string | null;
  clearingTaintBotId: string | null;
  runningOvernight: boolean;
  dispatchingHandoff: boolean;
  morningReport: MorningReport | null;
  handoffResult: HandoffRequest | null;
  errorMessage: string | null;
  daemonUrl?: string;
  onEditBotAvatar?: (bot: BotSummary) => void;
  onCloseCreateDrawer: () => void;
  onCloseModelDrawer: () => void;
  onCloseMcpDrawer: () => void;
  onCreateBot: (req: CreateBotRequest) => Promise<BotSummary>;
  onDraftWithLoom: () => void;
  onGetOnboardingModels: () => Promise<OnboardingModelsResponse>;
  onPullModel: (model: string) => Promise<PullModelResponse>;
  onGetProvidersStatus: () => Promise<ProvidersStatusResponse>;
  onSetProviderKey: (
    provider: ProviderKind,
    apiKey: string,
  ) => Promise<ProviderKeyResponse>;
  onDeleteProviderKey: (provider: ProviderKind) => Promise<ProviderKeyResponse>;
  onUpdateBotModel: (
    botId: string,
    payload: UpdateBotModelRequest,
  ) => Promise<UpdateBotModelResponse>;
  onGetBotMcp: (botId: string, discover?: boolean) => Promise<BotMcpResponse>;
  onPinBotMcpTool: (
    botId: string,
    server: string,
    toolName: string,
    schemaHash: string,
  ) => Promise<PinMcpToolResponse>;
  onListSchedules: (botId: string) => Promise<BotSchedule[]>;
  onCreateSchedule: (req: CreateScheduleRequest) => Promise<BotSchedule>;
  onToggleSchedule: (id: string, enabled?: boolean) => Promise<BotSchedule>;
  onResetSchedule: (id: string) => Promise<BotSchedule>;
  onDeleteSchedule: (id: string) => Promise<DeleteScheduleResponse>;
  onGetBotRules?: (botId: string) => Promise<BotRulesResponse>;
  onDeleteBotRule?: (
    botId: string,
    kind: "allow" | "block",
    rule: string,
  ) => Promise<BotRulesResponse>;
  onDismissError: () => void;
  onDismissMorningReport: () => void;
  onDismissHandoffResult: () => void;
  onSendMessage: (message: string) => void;
  onApprove: (tokenId: string, remember?: "allow") => void;
  onDeny: (tokenId: string, remember?: "block") => void;
  onResetBot: (botId: string) => void;
  onClearTaint: (botId: string) => void;
  onSetApprovalMode: (botId: string, mode: ApprovalMode) => Promise<void>;
  onRunOvernight: (botId: string, tasks: string[]) => Promise<void>;
  onDispatchHandoff: (req: HandoffRequest) => Promise<void>;
}

function formatTaintTooltip(
  taintState: Extract<TaintState, { status: "tainted" }>,
): string {
  const recent = [...taintState.sources].slice(-5).reverse();
  const header =
    taintState.sources.length === 1
      ? "External taint active (1 source) — sensitive tools require approval:"
      : `External taint active (${taintState.sources.length} sources) — sensitive tools require approval:`;
  const lines = recent.map((s) => `• ${s.tool}: ${s.summary}`);
  if (taintState.sources.length > recent.length) {
    lines.push(
      `…and ${taintState.sources.length - recent.length} earlier source(s)`,
    );
  }
  return [header, ...lines].join("\n");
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
      if (
        typeof obj.name === "string" &&
        ("arguments" in obj || "parameters" in obj)
      ) {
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

function CodeBlockCard({ lang, value }: { lang: string; value: string }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    const ok = await copyToClipboard(value);
    if (ok) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    }
  };

  return (
    <div className="chat-code-card">
      <div className="chat-code-header">
        <span className="chat-code-lang mono">{lang || "text"}</span>
        <button
          type="button"
          className={`copy-icon-btn ${copied ? "copy-icon-copied" : ""}`}
          onClick={() => void handleCopy()}
          title="Copy code"
        >
          {copied ? (
            <>
              <Check size={12} strokeWidth={1.8} />
              <span>Copied</span>
            </>
          ) : (
            <>
              <Copy size={12} strokeWidth={1.6} />
              <span>Copy</span>
            </>
          )}
        </button>
      </div>
      <pre className="chat-code-block mono">
        <code>{value}</code>
      </pre>
    </div>
  );
}

export function FormattedMessageContent({ content }: { content: string }) {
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
            <CodeBlockCard
              key={`b-${idx}`}
              lang={block.lang}
              value={block.value}
            />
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
  createDrawerOpen,
  modelDrawerOpen,
  mcpDrawerOpen,
  composerDraft,
  sending,
  resolvingToken,
  resettingBotId,
  clearingTaintBotId,
  runningOvernight,
  dispatchingHandoff,
  morningReport,
  handoffResult,
  errorMessage,
  streamingReply,
  daemonUrl,
  onEditBotAvatar,
  onCloseCreateDrawer,
  onCloseModelDrawer,
  onCloseMcpDrawer,
  onCreateBot,
  onDraftWithLoom,
  onGetOnboardingModels,
  onPullModel,
  onGetProvidersStatus,
  onSetProviderKey,
  onDeleteProviderKey,
  onUpdateBotModel,
  onGetBotMcp,
  onPinBotMcpTool,
  onListSchedules,
  onCreateSchedule,
  onToggleSchedule,
  onResetSchedule,
  onDeleteSchedule,
  onGetBotRules,
  onDeleteBotRule,
  onDismissError,
  onDismissMorningReport,
  onDismissHandoffResult,
  onSendMessage,
  onApprove,
  onDeny,
  onResetBot,
  onClearTaint,
  onSetApprovalMode,
  onRunOvernight,
  onDispatchHandoff,
}: CenterChatProps) {
  const [input, setInput] = useState("");
  const [turboConfirmOpen, setTurboConfirmOpen] = useState(false);
  const [activeDrawer, setActiveDrawer] = useState<
    "none" | "overnight" | "handoff" | "schedules" | "rules"
  >("none");
  const [overnightTasksText, setOvernightTasksText] = useState("");
  const [handoffTarget, setHandoffTarget] = useState("");
  const [handoffAssignment, setHandoffAssignment] = useState("");
  const [handoffAllowedPaths, setHandoffAllowedPaths] = useState("");
  const [handoffToolScope, setHandoffToolScope] = useState("");
  const [copiedHash, setCopiedHash] = useState<string | null>(null);

  const scrollRef = useRef<HTMLDivElement | null>(null);
  const composerRef = useRef<HTMLTextAreaElement | null>(null);

  const messages = session?.messages ?? [];
  const toolCards = session?.tool_cards ?? [];
  const pendingApprovals = session?.pending_approvals ?? [];
  const transcriptLayout = buildTranscriptLayout(
    messages,
    toolCards,
    pendingApprovals,
  );
  const botNames: Record<string, string> = {};
  for (const b of bots) {
    botNames[b.id] = b.name;
  }
  const status = session?.status ?? bot?.status ?? "idle";
  const taintState: TaintState =
    session?.taint_state ?? bot?.taint_state ?? { status: "clean" };

  const isKilled = status === "killed";
  const isWaitingApproval =
    status === "waiting_approval" || pendingApprovals.length > 0;
  const inputDisabled = !bot || isKilled || isWaitingApproval || sending;
  const isResetting = bot !== null && resettingBotId === bot.id;
  const isClearingTaint = bot !== null && clearingTaintBotId === bot.id;

  const workerBots = bots.filter(
    (b) => bot && b.id !== bot.id && b.role === "worker",
  );
  const delegateCandidates =
    workerBots.length > 0
      ? workerBots
      : bots.filter((b) => bot && b.id !== bot.id);

  useEffect(() => {
    setActiveDrawer("none");
  }, [bot?.id]);

  useEffect(() => {
    if (createDrawerOpen || modelDrawerOpen || mcpDrawerOpen) {
      setActiveDrawer("none");
    }
  }, [createDrawerOpen, modelDrawerOpen, mcpDrawerOpen]);

  useEffect(() => {
    if (composerDraft) {
      setInput(composerDraft.text);
      composerRef.current?.focus();
    }
  }, [composerDraft]);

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
              <BotAvatar
                botId={bot.id}
                botName={bot.name}
                avatarVersion={bot.avatar_version}
                avatarRecipe={bot.avatar_recipe}
                daemonUrl={daemonUrl}
                size={22}
                onEdit={onEditBotAvatar ? () => onEditBotAvatar(bot) : undefined}
              />
              <h1 className="chat-bot-name">{bot.name}</h1>
              {bot.role === "lead" && (
                <span className="chat-header-role mono">Lead</span>
              )}
              <span className="chat-header-sep" aria-hidden="true">
                ·
              </span>
              <span className="chat-header-profile mono">{bot.profile}</span>
              {taintState.status === "tainted" && (
                <div
                  className="chat-taint-group"
                  role="status"
                  aria-live="polite"
                >
                  <span
                    className="chat-taint-pill"
                    title={formatTaintTooltip(taintState)}
                  >
                    <ShieldAlert
                      size={12}
                      strokeWidth={1.7}
                      aria-hidden="true"
                    />
                    <span>External Taint</span>
                    {taintState.sources.length > 1 && (
                      <span className="chat-taint-count tabular">
                        {taintState.sources.length}
                      </span>
                    )}
                  </span>
                  <button
                    type="button"
                    className="chat-taint-clear-btn"
                    disabled={isClearingTaint}
                    onClick={() => onClearTaint(bot.id)}
                    title={`Clear session taint for ${bot.name} (POST /api/bots/${bot.id}/taint/clear)`}
                    aria-label={`Clear external taint for ${bot.name}`}
                  >
                    {isClearingTaint ? (
                      <>
                        <Loader2
                          size={11}
                          strokeWidth={1.7}
                          className="spin-icon"
                          aria-hidden="true"
                        />
                        <span>Clearing…</span>
                      </>
                    ) : (
                      <span>Clear Taint</span>
                    )}
                  </button>
                </div>
              )}
            </div>
            <div className="chat-header-right">
              {bot.role === "lead" && (
                <button
                  type="button"
                  className={`header-ghost-btn ${
                    activeDrawer === "handoff" ? "header-ghost-active" : ""
                  }`}
                  disabled={
                    isKilled ||
                    dispatchingHandoff ||
                    delegateCandidates.length === 0
                  }
                  onClick={() => {
                    if (createDrawerOpen) onCloseCreateDrawer();
                    if (modelDrawerOpen) onCloseModelDrawer();
                    setActiveDrawer((prev) =>
                      prev === "handoff" ? "none" : "handoff",
                    );
                  }}
                  title="Dispatch 1-hop scoped handoff to a worker agent (POST /api/handoffs)"
                >
                  <ArrowUpRight size={13} strokeWidth={1.6} aria-hidden="true" />
                  <span>{dispatchingHandoff ? "Delegating…" : "Handoff"}</span>
                </button>
              )}
              {onGetBotRules && onDeleteBotRule && (
                <button
                  type="button"
                  className={`header-ghost-btn ${
                    activeDrawer === "rules" ? "header-ghost-active" : ""
                  }`}
                  onClick={() => {
                    if (createDrawerOpen) onCloseCreateDrawer();
                    if (modelDrawerOpen) onCloseModelDrawer();
                    if (mcpDrawerOpen) onCloseMcpDrawer();
                    setActiveDrawer((prev) =>
                      prev === "rules" ? "none" : "rules",
                    );
                  }}
                  title="Inspect or revoke saved allow/block rules (GET/DELETE /api/bots/{id}/rules)"
                >
                  <ShieldCheck size={13} strokeWidth={1.6} aria-hidden="true" />
                  <span>Rules</span>
                </button>
              )}
              <button
                type="button"
                className={`header-ghost-btn ${
                  activeDrawer === "schedules" ? "header-ghost-active" : ""
                }`}
                onClick={() => {
                  if (createDrawerOpen) onCloseCreateDrawer();
                  if (modelDrawerOpen) onCloseModelDrawer();
                  if (mcpDrawerOpen) onCloseMcpDrawer();
                  setActiveDrawer((prev) =>
                    prev === "schedules" ? "none" : "schedules",
                  );
                }}
                title="Manage recurring schedules for this agent (GET/POST /api/schedules)"
              >
                <CalendarClock size={13} strokeWidth={1.6} aria-hidden="true" />
                <span>Schedules</span>
              </button>
              <button
                type="button"
                className={`header-ghost-btn ${
                  activeDrawer === "overnight" ? "header-ghost-active" : ""
                }`}
                disabled={isKilled || runningOvernight}
                onClick={() => {
                  if (createDrawerOpen) onCloseCreateDrawer();
                  if (modelDrawerOpen) onCloseModelDrawer();
                  if (mcpDrawerOpen) onCloseMcpDrawer();
                  setActiveDrawer((prev) =>
                    prev === "overnight" ? "none" : "overnight",
                  );
                }}
                title="Run autonomous overnight batch (POST /api/bots/{id}/overnight)"
              >
                <Moon size={13} strokeWidth={1.6} aria-hidden="true" />
                <span>{runningOvernight ? "Running…" : "Overnight"}</span>
              </button>
              <button
                type="button"
                className={`header-ghost-btn ${
                  isKilled ? "header-ghost-revive" : ""
                }`}
                disabled={isResetting || sending}
                onClick={() => onResetBot(bot.id)}
                title={
                  isKilled
                    ? `Revive ${bot.name} back to idle (POST /api/bots/${bot.id}/reset)`
                    : `Reset session for ${bot.name} (POST /api/bots/${bot.id}/reset)`
                }
              >
                <RotateCcw size={13} strokeWidth={1.6} aria-hidden="true" />
                <span>
                  {isResetting ? "Resetting…" : isKilled ? "Revive" : "Reset"}
                </span>
              </button>
            </div>
          </>
        ) : (
          <div className="chat-header-left">
            <h1 className="chat-bot-name text-muted">No agent selected</h1>
          </div>
        )}
      </div>

      {createDrawerOpen && (
        <CreateAgentDrawer
          hasLoom={bots.some((b) => b.id === "loom")}
          onCreateBot={onCreateBot}
          onDraftWithLoom={onDraftWithLoom}
          onClose={onCloseCreateDrawer}
        />
      )}

      {modelDrawerOpen && (
        <ModelRoutingDrawer
          activeBot={bot}
          onGetOnboardingModels={onGetOnboardingModels}
          onPullModel={onPullModel}
          onGetProvidersStatus={onGetProvidersStatus}
          onSetProviderKey={onSetProviderKey}
          onDeleteProviderKey={onDeleteProviderKey}
          onUpdateBotModel={onUpdateBotModel}
          onClose={onCloseModelDrawer}
        />
      )}

      {mcpDrawerOpen && (
        <McpDrawer
          activeBot={bot}
          onGetBotMcp={onGetBotMcp}
          onPinBotMcpTool={onPinBotMcpTool}
          onClose={onCloseMcpDrawer}
        />
      )}

      {bot && activeDrawer === "rules" && onGetBotRules && onDeleteBotRule && (
        <RulesDrawer
          botId={bot.id}
          botName={bot.name}
          onGetRules={onGetBotRules}
          onDeleteRule={onDeleteBotRule}
          onClose={() => setActiveDrawer("none")}
        />
      )}

      {bot && activeDrawer === "schedules" && (
        <SchedulesDrawer
          botId={bot.id}
          botName={bot.name}
          onListSchedules={onListSchedules}
          onCreateSchedule={onCreateSchedule}
          onToggleSchedule={onToggleSchedule}
          onResetSchedule={onResetSchedule}
          onDeleteSchedule={onDeleteSchedule}
          onClose={() => setActiveDrawer("none")}
        />
      )}

      {bot && activeDrawer === "overnight" && (
        <form
          className="inline-drawer"
          onSubmit={(e) => void handleOvernightSubmit(e)}
        >
          <div className="inline-drawer-inner">
            <div className="inline-drawer-header">
              <span className="drawer-title">Overnight autonomous batch</span>
              <button
                type="button"
                className="icon-btn-subtle"
                onClick={() => setActiveDrawer("none")}
                aria-label="Close overnight drawer"
              >
                <X size={14} strokeWidth={1.6} />
              </button>
            </div>
            <p className="inline-drawer-hint">
              One task per line. Reversible reads and workspace writes run
              automatically; destructive or external actions pause for approval.
            </p>
            <textarea
              id="overnight-tasks-input"
              name="overnightTasks"
              className="drawer-textarea mono"
              rows={3}
              value={overnightTasksText}
              onChange={(e) => setOvernightTasksText(e.target.value)}
              placeholder={
                "Summarize workspace README.md\nUpdate docs/notes.md with current status"
              }
              disabled={runningOvernight}
            />
            <div className="inline-drawer-footer">
              <button
                type="submit"
                className="btn-sm btn-primary"
                disabled={runningOvernight || !overnightTasksText.trim()}
              >
                {runningOvernight ? "Running overnight…" : "Run overnight batch"}
              </button>
            </div>
          </div>
        </form>
      )}

      {bot && bot.role === "lead" && activeDrawer === "handoff" && (
        <form
          className="inline-drawer"
          onSubmit={(e) => void handleHandoffSubmit(e)}
        >
          <div className="inline-drawer-inner">
            <div className="inline-drawer-header">
              <span className="drawer-title">Delegate 1-hop handoff</span>
              <button
                type="button"
                className="icon-btn-subtle"
                onClick={() => setActiveDrawer("none")}
                aria-label="Close handoff drawer"
              >
                <X size={14} strokeWidth={1.6} />
              </button>
            </div>
            <div className="drawer-grid">
              <label className="drawer-field">
                <span className="drawer-label">Target worker</span>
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
                <span className="drawer-label">Allowed paths (optional)</span>
                <input
                  id="handoff-paths-input"
                  name="allowedPaths"
                  type="text"
                  className="drawer-input mono"
                  value={handoffAllowedPaths}
                  onChange={(e) => setHandoffAllowedPaths(e.target.value)}
                  placeholder="src/lib.rs, README.md"
                  disabled={dispatchingHandoff}
                />
              </label>
              <label className="drawer-field">
                <span className="drawer-label">Tool scope (optional)</span>
                <input
                  id="handoff-tools-input"
                  name="toolScope"
                  type="text"
                  className="drawer-input mono"
                  value={handoffToolScope}
                  onChange={(e) => setHandoffToolScope(e.target.value)}
                  placeholder="file_read, file_write"
                  disabled={dispatchingHandoff}
                />
              </label>
            </div>
            <label className="drawer-field">
              <span className="drawer-label">Assignment</span>
              <textarea
                id="handoff-assignment-input"
                name="assignment"
                className="drawer-textarea"
                rows={2}
                value={handoffAssignment}
                onChange={(e) => setHandoffAssignment(e.target.value)}
                placeholder="Describe the concrete task for the worker agent…"
                disabled={dispatchingHandoff}
              />
            </label>
            <div className="inline-drawer-footer">
              <button
                type="submit"
                className="btn-sm btn-primary"
                disabled={
                  dispatchingHandoff ||
                  !handoffTarget ||
                  !handoffAssignment.trim()
                }
              >
                {dispatchingHandoff ? "Dispatching…" : "Dispatch handoff"}
              </button>
            </div>
          </div>
        </form>
      )}

      {errorMessage && (
        <div className="inline-alert inline-alert-error" role="alert">
          <div className="inline-alert-content">
            <AlertTriangle size={14} strokeWidth={1.6} aria-hidden="true" />
            <span className="mono">{errorMessage}</span>
          </div>
          <button
            type="button"
            className="icon-btn-subtle"
            onClick={onDismissError}
            aria-label="Dismiss error"
          >
            <X size={14} strokeWidth={1.6} />
          </button>
        </div>
      )}

      {isKilled && (
        <div className="inline-alert inline-alert-killed">
          <div className="inline-alert-content">
            <OctagonX size={14} strokeWidth={1.6} aria-hidden="true" />
            <span>
              Agent terminated by kill switch. Prompts and tool executions are
              blocked.
            </span>
          </div>
          {bot && (
            <button
              type="button"
              className="btn-xs btn-revive-subtle"
              disabled={isResetting}
              onClick={() => onResetBot(bot.id)}
            >
              <RotateCcw size={12} strokeWidth={1.6} aria-hidden="true" />
              <span>{isResetting ? "Reviving…" : "Revive"}</span>
            </button>
          )}
        </div>
      )}

      <div className="chat-transcript-scroll" ref={scrollRef}>
        <div className="chat-transcript-inner">
          {!bot ? (
            <div className="transcript-empty">
              <Layers size={20} strokeWidth={1.5} className="wb-empty-icon" />
              <div className="wb-empty-title">No agent selected</div>
              <div className="wb-empty-sub">
                Choose an agent from the sidebar to begin a session.
              </div>
            </div>
          ) : (
            <>
              {messages.length === 0 &&
                toolCards.length === 0 &&
                pendingApprovals.length === 0 &&
                !morningReport &&
                !handoffResult && (
                  <div className="transcript-empty">
                    <div className="transcript-empty-avatar">
                      <BotAvatar
                        botId={bot.id}
                        botName={bot.name}
                        avatarVersion={bot.avatar_version}
                        avatarRecipe={bot.avatar_recipe}
                        daemonUrl={daemonUrl}
                        size={48}
                        onEdit={
                          onEditBotAvatar
                            ? () => onEditBotAvatar(bot)
                            : undefined
                        }
                      />
                    </div>
                    <div className="transcript-empty-heading">{bot.name}</div>
                    <div className="wb-empty-sub">
                      {bot.description || "Session ready."} ·{" "}
                      <span className="mono nowrap">{bot.model}</span>
                    </div>
                  </div>
                )}

              {transcriptLayout.items.map((item) => {
                if (item.kind === "activity_run") {
                  return (
                    <ToolActivityGroup
                      key={item.run.id}
                      run={item.run}
                      currentBotName={bot.name}
                      botNames={botNames}
                      approvalsByCardId={transcriptLayout.approvalsByCardId}
                      resolvingToken={resolvingToken}
                      onApprove={onApprove}
                      onDeny={onDeny}
                    />
                  );
                }

                const { message: msg, index: idx } = item;
                if (msg.role === "tool") {
                  return null;
                }
                const rawContent = msg.content ?? "";
                const trimmedContent = rawContent.trim();
                const hasToolCalls = Boolean(
                  msg.tool_calls && msg.tool_calls.length > 0,
                );

                if (
                  msg.role === "assistant" &&
                  !hasToolCalls &&
                  isEmptyJsonContinuation(trimmedContent)
                ) {
                  return null;
                }

                const suppressRawJsonText =
                  msg.role === "assistant" &&
                  hasToolCalls &&
                  (trimmedContent.length === 0 ||
                    isEmptyJsonContinuation(trimmedContent) ||
                    isRawToolCallJson(trimmedContent));

                const showText =
                  trimmedContent.length > 0 && !suppressRawJsonText;

                if (!showText && !hasToolCalls) {
                  return null;
                }

                if (!showText && hasToolCalls) {
                  if (toolCards.length > 0) {
                    return null;
                  }
                  return (
                    <div key={`${idx}-tool-prop`} className="msg-tool-proposal mono">
                      <Layers size={13} strokeWidth={1.6} aria-hidden="true" />
                      <span>
                        Proposed{" "}
                        {msg.tool_calls!.map((tc) => tc.function.name).join(", ")}
                      </span>
                    </div>
                  );
                }

                if (msg.role === "user") {
                  return (
                    <div key={`${idx}-user`} className="msg-user-row">
                      <article className="msg-user-card">
                        <FormattedMessageContent content={rawContent} />
                      </article>
                    </div>
                  );
                }

                if (msg.role === "assistant" && !hasToolCalls) {
                  const leakedTool = detectMalformedToolCallSummary(trimmedContent);
                  if (leakedTool) {
                    return (
                      <article
                        key={`${idx}-${msg.role}`}
                        className="msg-assistant"
                      >
                        <div className="handoff-malformed-banner" role="alert">
                          <AlertTriangle
                            size={14}
                            strokeWidth={1.7}
                            aria-hidden="true"
                          />
                          <span>
                            Malformed response: model emitted a raw tool call (&quot;
                            {leakedTool}&quot;) as text instead of a prose summary.
                          </span>
                        </div>
                        <details className="tool-card" style={{ marginTop: 6 }}>
                          <summary className="tool-card-header">
                            <span className="tool-plain-summary">Raw response JSON</span>
                          </summary>
                          <div className="tool-card-body">
                            <pre className="code-surface mono">{trimmedContent}</pre>
                          </div>
                        </details>
                      </article>
                    );
                  }
                }

                return (
                  <article
                    key={`${idx}-${msg.role}`}
                    className={`msg-assistant ${
                      msg.role === "system" ? "msg-system" : ""
                    }`}
                  >
                    <FormattedMessageContent content={rawContent} />
                    {hasToolCalls && toolCards.length === 0 && (
                      <div className="msg-tool-proposal mono">
                        <Layers size={13} strokeWidth={1.6} aria-hidden="true" />
                        <span>
                          Proposed{" "}
                          {msg.tool_calls!.map((tc) => tc.function.name).join(", ")}
                        </span>
                      </div>
                    )}
                  </article>
                );
              })}

              {transcriptLayout.unmatchedApprovals.length > 0 && (
                <div className="approvals-stream">
                  {transcriptLayout.unmatchedApprovals.map((approval) => (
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
                <section
                  className="report-card"
                  aria-label="Overnight Morning Report"
                >
                  <div className="report-header">
                    <div className="report-title-group">
                      <Moon size={14} strokeWidth={1.6} aria-hidden="true" />
                      <span className="report-title">Morning report</span>
                      <span className="report-sep" aria-hidden="true">
                        ·
                      </span>
                      <span className="report-status mono">
                        {morningReport.final_status}
                      </span>
                      <span className="report-meta mono tabular">
                        seq {morningReport.tape_range.start_seq}..
                        {morningReport.tape_range.end_seq}
                      </span>
                    </div>
                    <button
                      type="button"
                      className="icon-btn-subtle"
                      onClick={onDismissMorningReport}
                      aria-label="Dismiss morning report"
                    >
                      <X size={14} strokeWidth={1.6} />
                    </button>
                  </div>

                  {morningReport.completed_tasks.length > 0 && (
                    <div className="report-section">
                      <div className="tool-section-label tabular">
                        Completed tasks ({morningReport.completed_tasks.length})
                      </div>
                      <div className="report-list">
                        {morningReport.completed_tasks.map((task, idx) => (
                          <div key={idx} className="report-task-item">
                            <div className="report-task-prompt">
                              <span>{task.prompt}</span>{" "}
                              <span className="mono text-muted tabular">
                                ({task.steps} steps)
                              </span>
                            </div>
                            {task.reply && (
                              <div className="report-task-reply">
                                {task.reply}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {morningReport.held_actions.length > 0 && (
                    <div className="report-section">
                      <div className="tool-section-label tabular">
                        Held for approval ({morningReport.held_actions.length})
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
                      <div className="tool-section-label tabular">
                        Failures ({morningReport.failures.length})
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
                      <div className="tool-section-label tabular">
                        Changed files ({morningReport.changed_files.length})
                      </div>
                      <div className="changed-files-list">
                        {morningReport.changed_files.map((file) => {
                          const isCopied = copiedHash === file.sha256;
                          return (
                            <div
                              key={`${file.path}:${file.sha256}`}
                              className="changed-file-row"
                            >
                              <span
                                className="changed-file-path mono"
                                title={file.path}
                              >
                                {formatDisplayPath(file.path)}
                              </span>
                              <div className="changed-file-hash-group">
                                <span
                                  className="changed-file-hash mono tabular"
                                  title={file.sha256}
                                >
                                  {file.sha256.slice(0, 12)}
                                </span>
                                <button
                                  type="button"
                                  className={`copy-icon-btn ${
                                    isCopied ? "copy-icon-copied" : ""
                                  }`}
                                  onClick={() => void handleCopySha(file.sha256)}
                                >
                                  {isCopied ? (
                                    <Check size={12} strokeWidth={1.8} />
                                  ) : (
                                    <Copy size={12} strokeWidth={1.6} />
                                  )}
                                  <span>{isCopied ? "Copied" : "SHA-256"}</span>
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

              {handoffResult &&
                handoffResult.from_bot === bot.id &&
                !isHandoffIdInToolCards(handoffResult.handoff_id, toolCards) && (
                <section
                  className="report-card"
                  aria-label="Handoff Verification Result"
                >
                  <div className="report-header">
                    <div className="report-title-group">
                      <ArrowUpRight
                        size={14}
                        strokeWidth={1.6}
                        aria-hidden="true"
                      />
                      <span className="report-title">Handoff</span>
                      <span className="text-secondary">
                        {formatBotDisplayName(handoffResult.from_bot, botNames)} →{" "}
                        {formatBotDisplayName(handoffResult.to_bot, botNames)}
                      </span>
                      {handoffResult.result && (
                        <span className="report-status mono">
                          {detectMalformedToolCallSummary(
                            handoffResult.result.summary,
                          )
                            ? "malformed"
                            : handoffResult.result.status}
                        </span>
                      )}
                    </div>
                    <button
                      type="button"
                      className="icon-btn-subtle"
                      onClick={onDismissHandoffResult}
                      aria-label="Dismiss handoff result"
                    >
                      <X size={14} strokeWidth={1.6} />
                    </button>
                  </div>
                  <div className="report-task-prompt">
                    {handoffResult.assignment}
                  </div>
                  {handoffResult.result && (() => {
                    const malformedTool = detectMalformedToolCallSummary(
                      handoffResult.result.summary,
                    );
                    return (
                      <>
                        {malformedTool ? (
                          <div className="handoff-malformed-banner" role="alert">
                            <AlertTriangle
                              size={14}
                              strokeWidth={1.7}
                              aria-hidden="true"
                            />
                            <span>
                              Malformed summary:{" "}
                              {formatBotDisplayName(handoffResult.to_bot, botNames)}{" "}
                              returned a raw tool call (&quot;{malformedTool}&quot;)
                              instead of prose findings.
                            </span>
                          </div>
                        ) : (
                          <div className="report-task-reply">
                            <FormattedMessageContent
                              content={handoffResult.result.summary}
                            />
                          </div>
                        )}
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
                                <div
                                  key={`${file.path}:${file.sha256}`}
                                  className="changed-file-row"
                                >
                                  <span
                                    className="changed-file-path mono"
                                    title={file.path}
                                  >
                                    {formatDisplayPath(file.path)}
                                  </span>
                                  <div className="changed-file-hash-group">
                                    <span
                                      className="changed-file-hash mono tabular"
                                      title={file.sha256}
                                    >
                                      {file.sha256.slice(0, 12)}
                                    </span>
                                    <button
                                      type="button"
                                      className={`copy-icon-btn ${
                                        isCopied ? "copy-icon-copied" : ""
                                      }`}
                                      onClick={() => void handleCopySha(file.sha256)}
                                    >
                                      {isCopied ? (
                                        <Check size={12} strokeWidth={1.8} />
                                      ) : (
                                        <Copy size={12} strokeWidth={1.6} />
                                      )}
                                      <span>{isCopied ? "Copied" : "SHA-256"}</span>
                                    </button>
                                  </div>
                                </div>
                              );
                            })}
                          </div>
                        )}
                      </>
                    );
                  })()}
                </section>
              )}

              {streamingReply &&
                !streamingReply.trimStart().startsWith('{"name"') && (
                  <article
                    className="msg-row msg-assistant msg-streaming"
                    aria-live="polite"
                    aria-label="Streaming response"
                  >
                    <div className="msg-meta">
                      <span className="msg-role">{bot.name}</span>
                      <span className="msg-streaming-badge mono">live</span>
                    </div>
                    <div className="msg-body">
                      <FormattedMessageContent content={streamingReply} />
                      <span className="streaming-caret" aria-hidden="true" />
                    </div>
                  </article>
                )}

              {(sending || runningOvernight || dispatchingHandoff) && (
                <div className="working-indicator">
                  <Loader2
                    size={14}
                    strokeWidth={1.6}
                    className="spin-icon"
                    aria-hidden="true"
                  />
                  <span>
                    {runningOvernight
                      ? "Running autonomous overnight batch…"
                      : dispatchingHandoff
                        ? "Executing scoped 1-hop handoff…"
                        : "Generating response…"}
                  </span>
                </div>
              )}
            </>
          )}
        </div>
      </div>

      <div className="composer-dock">
        {(() => {
          const approvalMode: ApprovalMode =
            session?.approval_mode ?? bot?.approval_mode ?? "ask";
          const isTurbo = approvalMode === "turbo";
          return (
            <form
              className={`composer-card ${isTurbo ? "composer-card-turbo" : ""}`}
              onSubmit={handleSubmit}
            >
              {turboConfirmOpen && bot && !isTurbo && (
                <div
                  className="turbo-confirm-popover"
                  role="dialog"
                  aria-label={`Enable Turbo mode for ${bot.name}`}
                >
                  <div className="turbo-confirm-body">
                    <div className="turbo-confirm-title">
                      <Zap size={13} strokeWidth={2} aria-hidden="true" />
                      <span>Enable Turbo for {bot.name}?</span>
                    </div>
                    <p className="turbo-confirm-copy">
                      {bot.role === "lead" ? (
                        <>
                          Auto-approves Ask prompts for {bot.name} and tasks it
                          delegates, inside the OS sandbox. Path containment,{" "}
                          <code>SOUL.md</code> protection, allowlists, and the
                          kill switch stay enforced.
                        </>
                      ) : (
                        <>
                          Auto-approves tool prompts inside the OS sandbox. Path
                          containment, <code>SOUL.md</code> protection,
                          allowlists, and the kill switch stay enforced.
                        </>
                      )}
                    </p>
                  </div>
                  <div className="turbo-confirm-actions">
                    <button
                      type="button"
                      className="btn-ghost"
                      onClick={() => setTurboConfirmOpen(false)}
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      className="btn-turbo-confirm"
                      onClick={() => {
                        setTurboConfirmOpen(false);
                        void onSetApprovalMode(bot.id, "turbo");
                      }}
                    >
                      Enable Turbo
                    </button>
                  </div>
                </div>
              )}
              <textarea
                ref={composerRef}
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
                    ? "Select an agent to begin…"
                    : isKilled
                      ? "Agent is stopped — click Revive to resume"
                      : isWaitingApproval
                        ? "Resolve the pending approval above before continuing…"
                        : `Message ${bot.name}…`
                }
              />
              <div className="composer-footer">
                <div className="composer-footer-left">
                  <div
                    className="approval-mode-switch"
                    role="radiogroup"
                    aria-label="Execution approval mode"
                  >
                    <button
                      type="button"
                      role="radio"
                      aria-checked={(bot?.approval_mode ?? "ask") === "ask"}
                      disabled={!bot || isKilled}
                      className={`approval-mode-btn ${
                        (bot?.approval_mode ?? "ask") === "ask" ? "active" : ""
                      }`}
                      title="Ask for human approval on destructive or escalated tool calls"
                      onClick={() => {
                        setTurboConfirmOpen(false);
                        if (bot && bot.approval_mode !== "ask") {
                          void onSetApprovalMode(bot.id, "ask");
                        }
                      }}
                    >
                      <ShieldCheck size={12} strokeWidth={1.8} aria-hidden="true" />
                      <span>Ask</span>
                    </button>
                    <button
                      type="button"
                      role="radio"
                      aria-checked={bot?.approval_mode === "auto"}
                      disabled={!bot || isKilled}
                      className={`approval-mode-btn ${
                        bot?.approval_mode === "auto" ? "active" : ""
                      }`}
                      title="Auto-approve intent-aligned actions via DeterministicIntentGate; falls back to Ask when unsure"
                      onClick={() => {
                        setTurboConfirmOpen(false);
                        if (bot && bot.approval_mode !== "auto") {
                          void onSetApprovalMode(bot.id, "auto");
                        }
                      }}
                    >
                      <span>Auto</span>
                    </button>
                    <button
                      type="button"
                      role="radio"
                      aria-checked={isTurbo}
                      disabled={!bot || isKilled}
                      className={`approval-mode-btn approval-mode-btn-turbo ${
                        isTurbo ? "active" : ""
                      }`}
                      title="Auto-approve Ask prompts inside the OS sandbox (hard denies remain enforced)"
                      onClick={() => {
                        if (!bot) return;
                        if (isTurbo) {
                          void onSetApprovalMode(bot.id, "ask");
                        } else {
                          setTurboConfirmOpen((v) => !v);
                        }
                      }}
                    >
                      <Zap size={12} strokeWidth={1.9} aria-hidden="true" />
                      <span>Turbo</span>
                    </button>
                  </div>
                  <span className="composer-hint">
                    Enter to send · Shift+Enter newline
                  </span>
                </div>
                <button
                  type="submit"
                  className="composer-send-btn"
                  disabled={inputDisabled || !input.trim()}
                  aria-label="Send message"
                  title="Send message (Enter)"
                >
                  {sending ? (
                    <Loader2 size={15} strokeWidth={2} className="spin-icon" />
                  ) : (
                    <ArrowUp size={15} strokeWidth={2} />
                  )}
                </button>
              </div>
            </form>
          );
        })()}
      </div>
    </main>
  );
}
