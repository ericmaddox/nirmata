import type { ChatMessage, PendingApproval, ToolCard } from "./types";

export interface ParsedHandoff {
  fromBot: string;
  toBot: string;
  assignment: string;
  status: string;
  summary: string | null;
  summaryIsMalformed: boolean;
  malformedToolName: string | null;
  evidenceTapeRef: string | null;
  handoffId: string | null;
}

export interface ToolActivityRun {
  id: string;
  cards: ToolCard[];
  collapsibleCards: ToolCard[];
  exceptionCards: ToolCard[];
  headerText: string;
  isRunning: boolean;
}

export type TranscriptItem =
  | { kind: "message"; index: number; message: ChatMessage }
  | { kind: "activity_run"; run: ToolActivityRun };

export interface TranscriptLayout {
  items: TranscriptItem[];
  approvalsByCardId: Record<string, PendingApproval>;
  unmatchedApprovals: PendingApproval[];
}

function stripOuterCodeFence(raw: string): string {
  const trimmed = raw.trim();
  const match = trimmed.match(
    /^```(?:[a-zA-Z0-9_-]+)?\s*\r?\n([\s\S]*?)\r?\n?```$/,
  );
  return match ? match[1].trim() : trimmed;
}

/**
 * Detects whether a handoff summary string is actually a raw tool-call JSON object
 * (e.g. `{"name": "web_search", "arguments": {...}}`) instead of prose findings.
 * Returns the invoked tool name if malformed, or `null` for normal prose.
 */
export function detectMalformedToolCallSummary(
  text: string | null | undefined,
): string | null {
  if (!text) return null;
  const inner = stripOuterCodeFence(text);
  if (!inner || (!inner.startsWith("{") && !inner.startsWith("["))) {
    return null;
  }

  try {
    const parsed: unknown = JSON.parse(inner);
    const extractToolName = (val: unknown): string | null => {
      if (!val || typeof val !== "object" || Array.isArray(val)) return null;
      const obj = val as Record<string, unknown>;
      if (
        typeof obj.name === "string" &&
        obj.name.trim().length > 0 &&
        ("arguments" in obj || "parameters" in obj)
      ) {
        return obj.name.trim();
      }
      if (
        typeof obj.to_bot === "string" &&
        obj.to_bot.trim().length > 0 &&
        typeof obj.assignment === "string" &&
        obj.assignment.trim().length > 0
      ) {
        return "handoff";
      }
      return null;
    };

    if (Array.isArray(parsed) && parsed.length > 0) {
      const names = parsed.map(extractToolName);
      if (names.every((n): n is string => n !== null)) {
        return names[0];
      }
      return null;
    }

    return extractToolName(parsed);
  } catch {
    return null;
  }
}

export function formatBotDisplayName(
  botId: string,
  botNames?: Record<string, string>,
): string {
  const trimmed = botId.trim();
  if (!trimmed) return "Agent";
  if (botNames && botNames[trimmed]) {
    return botNames[trimmed];
  }
  return trimmed.charAt(0).toUpperCase() + trimmed.slice(1);
}

export function isHandoffCard(card: ToolCard): boolean {
  return card.tool_name.trim().toLowerCase() === "handoff";
}

/**
 * Formats a non-handoff tool invocation as a single plain-language action line
 * (e.g. "Write hello_world.py", "Run ./hello_world.sh", "Search web for \"trends\"").
 * Raw JSON arguments remain accessible behind per-row disclosure.
 */
export function formatToolActionSummary(
  card: ToolCard,
  formatPath: (p: string) => string = (p) => p,
): string {
  const args =
    card.args && typeof card.args === "object" && !Array.isArray(card.args)
      ? (card.args as Record<string, unknown>)
      : {};
  const str = (keys: string[]): string | null => {
    for (const k of keys) {
      const v = args[k];
      if (typeof v === "string" && v.trim()) return v.trim();
    }
    return null;
  };
  const pathVal = (): string | null => {
    if (card.changed_files.length > 0) {
      return formatPath(card.changed_files[0].path);
    }
    const raw = str(["path", "file_path", "filepath", "file", "target", "dir", "directory"]);
    return raw ? formatPath(raw) : null;
  };

  const name = card.tool_name.trim().toLowerCase();
  switch (name) {
    case "file_read": {
      const p = pathVal();
      return p ? `Read ${p}` : "Read file";
    }
    case "file_write": {
      const p = pathVal();
      return p ? `Write ${p}` : "Write file";
    }
    case "file_edit": {
      const p = pathVal();
      return p ? `Edit ${p}` : "Edit file";
    }
    case "search_files": {
      const q = str(["pattern", "query", "glob"]);
      return q ? `Search files for "${q}"` : "Search files";
    }
    case "argv_exec": {
      if (Array.isArray(args.argv) && args.argv.every((v) => typeof v === "string")) {
        return `Run ${(args.argv as string[]).join(" ")}`;
      }
      if (typeof args.program === "string") {
        const rest = Array.isArray(args.args)
          ? (args.args as unknown[]).filter((v): v is string => typeof v === "string")
          : [];
        return `Run ${[args.program, ...rest].join(" ")}`;
      }
      return "Run command";
    }
    case "shell": {
      const cmd = str(["command", "cmd"]);
      return cmd ? `Run shell: ${cmd}` : "Run shell command";
    }
    case "python": {
      const sp = str(["script_path"]);
      return sp ? `Run Python ${formatPath(sp)}` : "Run Python snippet";
    }
    case "web_search": {
      const q = str(["query", "q"]);
      return q ? `Search web for "${q}"` : "Search web";
    }
    case "web_fetch": {
      const u = str(["url"]);
      return u ? `Fetch ${u}` : "Fetch web page";
    }
    case "load_skill": {
      const s = str(["name", "skill"]);
      return s ? `Load skill ${s}` : "Load skill";
    }
    case "tool_search": {
      const q = str(["query"]);
      return q ? `Search tools for "${q}"` : "Search tools";
    }
    case "browser_control": {
      const action = str(["action"]) ?? "interact";
      const target = str(["url", "selector", "text"]);
      return target ? `Browser ${action}: ${target}` : `Browser ${action}`;
    }
    case "mcp_call": {
      const server = str(["server"]);
      const tool = str(["tool", "tool_name"]);
      if (server && tool) return `MCP ${server}.${tool}`;
      return tool ? `MCP ${tool}` : "Call MCP tool";
    }
    default: {
      const humanName = card.tool_name.replace(/_/g, " ");
      const capitalized = humanName.charAt(0).toUpperCase() + humanName.slice(1);
      const preview = pathVal() ?? str(["url", "query", "pattern", "command", "cmd", "name"]);
      return preview ? `${capitalized} ${preview}` : capitalized;
    }
  }
}

/**
 * Returns `true` when `handoffId` is already represented inline by a `handoff` ToolCard
 * so the UI does not render a duplicate bottom-pinned handoff banner.
 */
export function isHandoffIdInToolCards(
  handoffId: string,
  toolCards: ToolCard[],
): boolean {
  for (const card of toolCards) {
    if (!isHandoffCard(card)) continue;
    const parsed = parseHandoffCard(card);
    if (parsed?.handoffId === handoffId) {
      return true;
    }
  }
  return false;
}

function parseJsonObject(raw: string | null): Record<string, unknown> | null {
  if (!raw) return null;
  try {
    const parsed: unknown = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    // Non-JSON output (e.g. policy denial reason or error string).
  }
  return null;
}

export function parseHandoffCard(
  card: ToolCard,
  fallbackFromBot?: string,
  botNames?: Record<string, string>,
): ParsedHandoff | null {
  if (!isHandoffCard(card)) return null;

  const argsObj =
    card.args && typeof card.args === "object" && !Array.isArray(card.args)
      ? (card.args as Record<string, unknown>)
      : {};
  const outObj = parseJsonObject(card.output);

  const rawFrom =
    (typeof outObj?.from_bot === "string" && outObj.from_bot.trim()) ||
    fallbackFromBot ||
    "Coordinator";
  const rawTo =
    (typeof outObj?.to_bot === "string" && outObj.to_bot.trim()) ||
    (typeof argsObj.to_bot === "string" && argsObj.to_bot.trim()) ||
    "Worker";

  const assignment =
    (typeof argsObj.assignment === "string" && argsObj.assignment.trim()) ||
    "delegated task";

  const rawStatus =
    typeof outObj?.status === "string" && outObj.status.trim()
      ? outObj.status.trim().toLowerCase()
      : card.status;

  const summary =
    typeof outObj?.summary === "string" && outObj.summary.trim().length > 0
      ? outObj.summary.trim()
      : null;

  const malformedToolName = detectMalformedToolCallSummary(summary);
  const summaryIsMalformed =
    malformedToolName !== null ||
    Boolean(summary && summary.startsWith("Malformed summary:"));

  const evidenceTapeRef =
    typeof outObj?.evidence_tape_ref === "string" &&
    outObj.evidence_tape_ref.trim().length > 0
      ? outObj.evidence_tape_ref.trim()
      : null;

  const handoffId =
    typeof outObj?.handoff_id === "string" && outObj.handoff_id.trim().length > 0
      ? outObj.handoff_id.trim()
      : null;

  return {
    fromBot: formatBotDisplayName(rawFrom, botNames),
    toBot: formatBotDisplayName(rawTo, botNames),
    assignment,
    status: summaryIsMalformed && rawStatus === "verified" ? "malformed" : rawStatus,
    summary,
    summaryIsMalformed,
    malformedToolName,
    evidenceTapeRef,
    handoffId,
  };
}

/**
 * Returns `true` when a card is an exception that must always render expanded
 * inside its run's group regardless of whether the parent header is collapsed:
 * approval requests, denials, errors, repaired tool calls, and malformed/failed handoffs.
 */
export function isExceptionCard(
  card: ToolCard,
  pendingApproval?: PendingApproval,
): boolean {
  if (pendingApproval) {
    return true;
  }
  if (
    card.status === "needs_approval" ||
    card.status === "denied" ||
    card.status === "error"
  ) {
    return true;
  }
  if (card.is_repaired) {
    return true;
  }
  if (isHandoffCard(card)) {
    const parsed = parseHandoffCard(card);
    if (
      parsed &&
      (parsed.summaryIsMalformed ||
        parsed.status === "failed" ||
        parsed.status === "pending" ||
        parsed.status === "malformed")
    ) {
      return true;
    }
  }
  return false;
}

export function exceptionBadgeLabel(
  card: ToolCard,
  pendingApproval?: PendingApproval,
): string | null {
  if (pendingApproval || card.status === "needs_approval") return "Approval required";
  if (card.status === "denied") return "Denied";
  if (isHandoffCard(card)) {
    const parsed = parseHandoffCard(card);
    if (parsed?.summaryIsMalformed) return "Malformed summary";
    if (parsed?.status === "failed") return "Failed";
    if (parsed?.status === "pending") return "Awaiting approval";
  }
  if (card.status === "error") return "Error";
  if (card.is_repaired) return "Repaired";
  return null;
}

export function formatDurationMs(ms: number): string {
  const totalSeconds = Math.max(1, Math.round(ms / 1000));
  if (totalSeconds < 60) {
    return `${totalSeconds}s`;
  }
  const mins = Math.floor(totalSeconds / 60);
  const secs = totalSeconds % 60;
  return secs > 0 ? `${mins}m ${secs}s` : `${mins}m`;
}

function summarizeRunCounts(cards: ToolCard[]): string {
  const handoffCount = cards.filter(isHandoffCard).length;
  const toolCount = cards.length - handoffCount;
  const parts: string[] = [];
  if (handoffCount > 0) {
    parts.push(`${handoffCount} ${handoffCount === 1 ? "handoff" : "handoffs"}`);
  }
  if (toolCount > 0) {
    parts.push(`${toolCount} ${toolCount === 1 ? "tool" : "tools"}`);
  }
  return parts.join(", ");
}

function summarizeRunStatuses(
  cards: ToolCard[],
  approvalsByCardId: Record<string, PendingApproval> = {},
): string {
  const running = cards.filter((c) => c.status === "running").length;
  if (running > 0) {
    return "in progress";
  }

  let verified = 0;
  let completed = 0;
  let needsApproval = 0;
  let denied = 0;
  let malformed = 0;
  let failed = 0;
  let repaired = 0;

  for (const card of cards) {
    if (card.is_repaired) {
      repaired += 1;
    }
    if (approvalsByCardId[card.id] || card.status === "needs_approval") {
      needsApproval += 1;
      continue;
    }
    if (card.status === "denied") {
      denied += 1;
      continue;
    }
    if (isHandoffCard(card)) {
      const parsed = parseHandoffCard(card);
      if (parsed?.summaryIsMalformed) {
        malformed += 1;
      } else if (parsed?.status === "verified" && card.status === "completed") {
        verified += 1;
      } else if (parsed?.status === "pending") {
        needsApproval += 1;
      } else if (parsed?.status === "failed" || card.status === "error") {
        failed += 1;
      } else {
        completed += 1;
      }
      continue;
    }
    if (card.status === "error") {
      failed += 1;
    } else if (card.status === "completed") {
      completed += 1;
    }
  }

  const allHandoffs = cards.every(isHandoffCard);
  const hasIssues =
    needsApproval > 0 || denied > 0 || malformed > 0 || failed > 0 || repaired > 0;

  if (!hasIssues) {
    if (allHandoffs && verified === cards.length) {
      return cards.length === 1 ? "verified" : "all verified";
    }
    if (verified > 0 && completed > 0) {
      return `${verified} verified, ${completed} completed`;
    }
    return "completed";
  }

  const statusParts: string[] = [];
  if (verified > 0) statusParts.push(`${verified} verified`);
  if (completed > 0) statusParts.push(`${completed} completed`);
  if (needsApproval > 0) statusParts.push(`${needsApproval} needs approval`);
  if (denied > 0) statusParts.push(`${denied} denied`);
  if (malformed > 0) statusParts.push(`${malformed} malformed`);
  if (failed > 0) statusParts.push(`${failed} failed`);
  if (repaired > 0) statusParts.push(`${repaired} repaired`);
  return statusParts.join(", ");
}

function buildRunHeader(
  cards: ToolCard[],
  isRunning: boolean,
  approvalsByCardId: Record<string, PendingApproval> = {},
): string {
  let minStart: number | null = null;
  let maxEnd: number | null = null;

  for (const card of cards) {
    if (typeof card.started_at_ms === "number" && card.started_at_ms > 0) {
      minStart =
        minStart === null ? card.started_at_ms : Math.min(minStart, card.started_at_ms);
    }
    const endCandidate =
      typeof card.completed_at_ms === "number" && card.completed_at_ms > 0
        ? card.completed_at_ms
        : typeof card.started_at_ms === "number" && card.started_at_ms > 0
          ? card.started_at_ms
          : null;
    if (endCandidate !== null) {
      maxEnd = maxEnd === null ? endCandidate : Math.max(maxEnd, endCandidate);
    }
  }

  const timePart = isRunning
    ? "Working…"
    : minStart !== null && maxEnd !== null && maxEnd >= minStart
      ? `Worked for ${formatDurationMs(maxEnd - minStart)}`
      : "Worked";

  const countPart = summarizeRunCounts(cards);
  const statusPart = summarizeRunStatuses(cards, approvalsByCardId);

  return [timePart, countPart, statusPart].filter(Boolean).join(" · ");
}

function buildRunFromCards(
  id: string,
  cards: ToolCard[],
  approvalsByCardId: Record<string, PendingApproval> = {},
): ToolActivityRun {
  const exceptionCards: ToolCard[] = [];
  const collapsibleCards: ToolCard[] = [];
  for (const card of cards) {
    if (isExceptionCard(card, approvalsByCardId[card.id])) {
      exceptionCards.push(card);
    } else {
      collapsibleCards.push(card);
    }
  }
  const isRunning = cards.some((c) => c.status === "running");
  return {
    id,
    cards,
    collapsibleCards,
    exceptionCards,
    headerText: buildRunHeader(cards, isRunning, approvalsByCardId),
    isRunning,
  };
}

/**
 * Groups consecutive `ToolCard`s by `run_id` (falling back to a single group for
 * legacy persisted cards without `run_id`).
 */
export function groupToolCardsByRun(
  cards: ToolCard[],
  approvalsByCardId: Record<string, PendingApproval> = {},
): ToolActivityRun[] {
  if (cards.length === 0) return [];

  const buckets: { key: string; cards: ToolCard[] }[] = [];
  for (const card of cards) {
    const key = card.run_id ?? "__legacy__";
    const last = buckets[buckets.length - 1];
    if (last && last.key === key) {
      last.cards.push(card);
    } else {
      buckets.push({ key, cards: [card] });
    }
  }

  return buckets.map((bucket, idx) =>
    buildRunFromCards(`${bucket.key}-${idx}`, bucket.cards, approvalsByCardId),
  );
}

interface TurnSegment {
  entries: { index: number; message: ChatMessage }[];
  toolCallIds: Set<string>;
  toolCallSlots: { id: string; name: string; consumed: boolean }[];
}

/**
 * Interleaves `messages` and `toolCards` in exact chronological transcript order so
 * every run's activity group is anchored inline to the turn that produced it (before
 * that turn's final assistant prose reply) and scrolls up naturally when new messages
 * arrive. Also links unresolved `pendingApprovals` directly onto their `ToolCard`s.
 */
export function buildTranscriptLayout(
  messages: ChatMessage[],
  toolCards: ToolCard[],
  pendingApprovals: PendingApproval[],
): TranscriptLayout {
  // 1. Link pending approvals to their matching ToolCard IDs.
  const approvalsByCardId: Record<string, PendingApproval> = {};
  const unmatchedApprovals: PendingApproval[] = [];
  const matchedCardIds = new Set<string>();

  for (const approval of pendingApprovals) {
    let targetCard: ToolCard | undefined;
    if (approval.card_id) {
      targetCard = toolCards.find(
        (c) => c.id === approval.card_id && !matchedCardIds.has(c.id),
      );
    }
    if (!targetCard) {
      targetCard = toolCards.find(
        (c) =>
          !matchedCardIds.has(c.id) &&
          c.status === "needs_approval" &&
          c.tool_name === approval.tool_name,
      );
    }
    if (targetCard) {
      approvalsByCardId[targetCard.id] = approval;
      matchedCardIds.add(targetCard.id);
    } else {
      unmatchedApprovals.push(approval);
    }
  }

  if (messages.length === 0) {
    const runs = groupToolCardsByRun(toolCards, approvalsByCardId);
    return {
      items: runs.map((run) => ({ kind: "activity_run", run })),
      approvalsByCardId,
      unmatchedApprovals,
    };
  }

  // 2. Partition messages into user-delimited turns.
  const turns: TurnSegment[] = [];
  const createTurn = (): TurnSegment => ({
    entries: [],
    toolCallIds: new Set<string>(),
    toolCallSlots: [],
  });

  for (let i = 0; i < messages.length; i += 1) {
    const msg = messages[i];
    if (msg.role === "user" || turns.length === 0) {
      turns.push(createTurn());
    }
    const turn = turns[turns.length - 1];
    turn.entries.push({ index: i, message: msg });

    if (msg.role === "assistant" && msg.tool_calls && msg.tool_calls.length > 0) {
      for (const tc of msg.tool_calls) {
        if (!turn.toolCallIds.has(tc.id)) {
          turn.toolCallIds.add(tc.id);
          turn.toolCallSlots.push({
            id: tc.id,
            name: tc.function.name,
            consumed: false,
          });
        }
      }
    } else if (msg.role === "tool" && msg.tool_call_id) {
      if (!turn.toolCallIds.has(msg.tool_call_id)) {
        turn.toolCallIds.add(msg.tool_call_id);
        turn.toolCallSlots.push({
          id: msg.tool_call_id,
          name: msg.name ?? "",
          consumed: false,
        });
      }
    }
  }

  // 3. Anchor each ToolCard to its turn.
  const cardTurnIndex = new Array<number | null>(toolCards.length).fill(null);
  const runIdToTurn = new Map<string, number>();

  // Pass 1: exact `tool_call_id` match.
  for (let c = 0; c < toolCards.length; c += 1) {
    const card = toolCards[c];
    if (!card.tool_call_id) continue;
    for (let t = 0; t < turns.length; t += 1) {
      if (turns[t].toolCallIds.has(card.tool_call_id)) {
        cardTurnIndex[c] = t;
        if (card.run_id) {
          runIdToTurn.set(card.run_id, t);
        }
        const slot = turns[t].toolCallSlots.find(
          (s) => !s.consumed && s.id === card.tool_call_id,
        );
        if (slot) slot.consumed = true;
        break;
      }
    }
  }

  // Pass 2: propagate `run_id` to sibling cards in the same run.
  for (let c = 0; c < toolCards.length; c += 1) {
    if (cardTurnIndex[c] !== null) continue;
    const rid = toolCards[c].run_id;
    if (rid && runIdToTurn.has(rid)) {
      cardTurnIndex[c] = runIdToTurn.get(rid)!;
    }
  }

  // Pass 3: legacy cards without `tool_call_id` — match in chronological order against
  // unconsumed tool-call slots in each turn (preferring matching tool_name).
  for (let c = 0; c < toolCards.length; c += 1) {
    if (cardTurnIndex[c] !== null) continue;
    const card = toolCards[c];
    let assigned: number | null = null;
    for (let t = 0; t < turns.length; t += 1) {
      const slot = turns[t].toolCallSlots.find(
        (s) => !s.consumed && (s.name === card.tool_name || s.name === ""),
      );
      if (slot) {
        slot.consumed = true;
        assigned = t;
        break;
      }
    }
    if (assigned === null) {
      for (let t = 0; t < turns.length; t += 1) {
        const slot = turns[t].toolCallSlots.find((s) => !s.consumed);
        if (slot) {
          slot.consumed = true;
          assigned = t;
          break;
        }
      }
    }
    if (assigned === null) {
      // Fallback: attach to the last turn that had any tool activity, or the final turn.
      for (let t = turns.length - 1; t >= 0; t -= 1) {
        if (turns[t].toolCallSlots.length > 0) {
          assigned = t;
          break;
        }
      }
      if (assigned === null) {
        assigned = turns.length - 1;
      }
    }
    cardTurnIndex[c] = assigned;
    if (card.run_id && !runIdToTurn.has(card.run_id)) {
      runIdToTurn.set(card.run_id, assigned);
    }
  }

  const cardsByTurn: ToolCard[][] = turns.map(() => []);
  for (let c = 0; c < toolCards.length; c += 1) {
    const t = cardTurnIndex[c] ?? turns.length - 1;
    cardsByTurn[t].push(toolCards[c]);
  }

  // 4. Emit interleaved TranscriptItem[] per turn:
  //    [user message] -> [any pre-tool messages] -> [turn's activity_run(s)] -> [final assistant prose]
  const items: TranscriptItem[] = [];

  for (let t = 0; t < turns.length; t += 1) {
    const turn = turns[t];
    const turnCards = cardsByTurn[t];

    if (turnCards.length === 0) {
      for (const entry of turn.entries) {
        items.push({
          kind: "message",
          index: entry.index,
          message: entry.message,
        });
      }
      continue;
    }

    // Find the last index in this turn that is a tool call / tool result so the run's
    // activity group renders right after the tool phase and right before the final prose reply.
    let lastToolEntryIdx = -1;
    for (let k = 0; k < turn.entries.length; k += 1) {
      const m = turn.entries[k].message;
      if (
        m.role === "tool" ||
        (m.role === "assistant" && m.tool_calls && m.tool_calls.length > 0)
      ) {
        lastToolEntryIdx = k;
      }
    }

    const insertAfter = lastToolEntryIdx >= 0 ? lastToolEntryIdx : 0;
    const turnRuns = groupToolCardsByRun(turnCards, approvalsByCardId).map((run, rIdx) => ({
      ...run,
      id: `turn-${t}-${run.id}-${rIdx}`,
    }));

    let inserted = false;
    for (let k = 0; k < turn.entries.length; k += 1) {
      const entry = turn.entries[k];
      items.push({
        kind: "message",
        index: entry.index,
        message: entry.message,
      });
      if (k === insertAfter) {
        for (const run of turnRuns) {
          items.push({ kind: "activity_run", run });
        }
        inserted = true;
      }
    }
    if (!inserted) {
      for (const run of turnRuns) {
        items.push({ kind: "activity_run", run });
      }
    }
  }

  return {
    items,
    approvalsByCardId,
    unmatchedApprovals,
  };
}
