import type { ToolCard } from "./types";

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
 * regardless of the parent run group's collapsed state:
 * approval requests, denials, errors, repaired tool calls, and malformed/failed handoffs.
 */
export function isExceptionCard(card: ToolCard): boolean {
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

export function exceptionBadgeLabel(card: ToolCard): string | null {
  if (card.status === "needs_approval") return "Approval required";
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

function summarizeRunStatuses(cards: ToolCard[]): string {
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
    if (card.status === "needs_approval") {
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

function buildRunHeader(cards: ToolCard[], isRunning: boolean): string {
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
  const statusPart = summarizeRunStatuses(cards);

  return [timePart, countPart, statusPart].filter(Boolean).join(" · ");
}

/**
 * Groups consecutive `ToolCard`s by `run_id` (falling back to a single group for
 * legacy persisted cards without `run_id`), separating exception cards so they
 * always render expanded regardless of group disclosure state.
 */
export function groupToolCardsByRun(cards: ToolCard[]): ToolActivityRun[] {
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

  return buckets.map((bucket, idx) => {
    const exceptionCards: ToolCard[] = [];
    const collapsibleCards: ToolCard[] = [];
    for (const card of bucket.cards) {
      if (isExceptionCard(card)) {
        exceptionCards.push(card);
      } else {
        collapsibleCards.push(card);
      }
    }
    const isRunning = bucket.cards.some((c) => c.status === "running");
    return {
      id: `${bucket.key}-${idx}`,
      cards: bucket.cards,
      collapsibleCards,
      exceptionCards,
      headerText: buildRunHeader(bucket.cards, isRunning),
      isRunning,
    };
  });
}
