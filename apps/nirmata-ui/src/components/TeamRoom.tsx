import { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowUp,
  Loader2,
  RotateCcw,
  ShieldAlert,
  Users,
  X,
} from "lucide-react";
import type { BotSummary, TeamRoomMessage } from "../types";
import { FormattedMessageContent } from "./CenterChat";

interface TeamRoomProps {
  bots: BotSummary[];
  messages: TeamRoomMessage[];
  sending: boolean;
  errorMessage: string | null;
  onDismissError: () => void;
  onSendMessage: (message: string) => void;
  onReset: () => void;
  onOpenBot: (botId: string) => void;
}

const STARTER_PROMPTS = [
  "@forge list files in your workspace",
  "@forge run hello_world.py and tell me what it printed",
  "@scout summarize recent Rust 1.x highlights",
];

const BOT_TONES = ["slate", "amber", "emerald", "violet"] as const;
type BotTone = (typeof BOT_TONES)[number];

/** Deterministic, subtle per-bot accent tone for monograms and @mention pills. */
function botToneClass(botId?: string | null): string {
  const id = (botId ?? "").trim().toLowerCase();
  let tone: BotTone;
  if (id === "coordinator") {
    tone = "slate";
  } else if (id === "forge") {
    tone = "amber";
  } else if (id === "scout") {
    tone = "emerald";
  } else if (id === "loom") {
    tone = "violet";
  } else {
    let hash = 0;
    for (let i = 0; i < id.length; i += 1) {
      hash = (hash * 31 + id.charCodeAt(i)) >>> 0;
    }
    tone = BOT_TONES[hash % BOT_TONES.length];
  }
  return `team-tone-${tone}`;
}

function getInitials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "?";
  if (parts.length === 1) return parts[0].slice(0, 1).toUpperCase();
  return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
}

/** Finds the active `@query` mention immediately preceding the textarea cursor. */
function detectActiveMention(
  text: string,
  cursor: number,
): { start: number; query: string } | null {
  const before = text.slice(0, cursor);
  const match = /(?:^|[\s,(])@([a-zA-Z0-9_-]*)$/.exec(before);
  if (!match) return null;
  const query = match[1];
  const start = before.length - query.length - 1;
  return { start, query };
}

/** Resolves the bots that will receive the current draft message. */
function resolveDraftTargets(text: string, bots: BotSummary[]): string[] {
  const known = new Map(bots.map((b) => [b.id.toLowerCase(), b.id]));
  const seen = new Set<string>();
  const matched: string[] = [];
  const regex = /(?:^|[\s,(])@([a-zA-Z0-9_-]+)/g;
  let m: RegExpExecArray | null;
  while ((m = regex.exec(text)) !== null) {
    const canonical = known.get(m[1].toLowerCase());
    if (canonical && !seen.has(canonical)) {
      seen.add(canonical);
      matched.push(canonical);
    }
  }
  if (matched.length > 0) return matched;
  const lead =
    bots.find((b) => b.role === "lead") ??
    bots.find((b) => b.id.toLowerCase() === "coordinator") ??
    bots[0];
  return lead ? [lead.id] : [];
}

export function TeamRoom({
  bots,
  messages,
  sending,
  errorMessage,
  onDismissError,
  onSendMessage,
  onReset,
  onOpenBot,
}: TeamRoomProps) {
  const [draft, setDraft] = useState("");
  const [cursor, setCursor] = useState(0);
  const [activeIdx, setActiveIdx] = useState(0);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const scrollEndRef = useRef<HTMLDivElement | null>(null);

  const mentionMatch = useMemo(
    () => detectActiveMention(draft, cursor),
    [draft, cursor],
  );

  const mentionCandidates = useMemo(() => {
    if (!mentionMatch) return [];
    const q = mentionMatch.query.toLowerCase();
    return bots.filter(
      (b) =>
        b.id.toLowerCase().includes(q) || b.name.toLowerCase().includes(q),
    );
  }, [bots, mentionMatch]);

  const draftTargets = useMemo(
    () => resolveDraftTargets(draft, bots),
    [draft, bots],
  );

  useEffect(() => {
    setActiveIdx(0);
  }, [mentionMatch?.query]);

  useEffect(() => {
    if (typeof scrollEndRef.current?.scrollIntoView === "function") {
      scrollEndRef.current.scrollIntoView({ behavior: "smooth" });
    }
  }, [messages.length, sending]);

  const insertMention = (botId: string) => {
    if (!mentionMatch) return;
    const before = draft.slice(0, mentionMatch.start);
    const after = draft.slice(cursor);
    const inserted = `@${botId} `;
    const next = `${before}${inserted}${after}`;
    setDraft(next);
    const nextPos = before.length + inserted.length;
    setCursor(nextPos);
    requestAnimationFrame(() => {
      textareaRef.current?.focus();
      textareaRef.current?.setSelectionRange(nextPos, nextPos);
    });
  };

  const submit = () => {
    const trimmed = draft.trim();
    if (!trimmed || sending) return;
    onSendMessage(trimmed);
    setDraft("");
    setCursor(0);
  };

  return (
    <main className="col-center">
      <header className="chat-header">
        <div className="chat-header-left">
          <Users
            size={14}
            strokeWidth={1.7}
            className="team-header-icon"
            aria-hidden="true"
          />
          <h1 className="chat-bot-name">Team Room</h1>
          <span className="chat-header-sep" aria-hidden="true">
            ·
          </span>
          <span className="chat-header-profile">
            {bots.length} {bots.length === 1 ? "agent" : "agents"} · @mention to
            route
          </span>
        </div>
        <div className="chat-header-right">
          <button
            type="button"
            className="header-ghost-btn"
            onClick={onReset}
            disabled={sending || messages.length === 0}
            title="Clear Team Room history"
          >
            <RotateCcw size={13} strokeWidth={1.6} aria-hidden="true" />
            <span>Reset</span>
          </button>
        </div>
      </header>

      {errorMessage && (
        <div className="inline-alert inline-alert-error" role="alert">
          <div className="inline-alert-content">
            <AlertTriangle size={14} strokeWidth={1.7} aria-hidden="true" />
            <span>{errorMessage}</span>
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

      <div className="chat-transcript-scroll">
        <div className="chat-transcript-inner">
          {messages.length === 0 ? (
            <div className="transcript-empty">
              <div className="team-empty-icon" aria-hidden="true">
                <Users size={20} strokeWidth={1.5} />
              </div>
              <div className="transcript-empty-heading">
                One thread for your whole team
              </div>
              <div className="wb-empty-sub team-empty-sub">
                Mention <span className="mono">@forge</span>,{" "}
                <span className="mono">@scout</span>, or{" "}
                <span className="mono">@loom</span> to route directly, or send
                normally for Coordinator.
              </div>
              <div className="team-starter-list">
                {STARTER_PROMPTS.map((prompt) => (
                  <button
                    key={prompt}
                    type="button"
                    className="team-starter-chip"
                    onClick={() => {
                      setDraft(prompt);
                      setCursor(prompt.length);
                      textareaRef.current?.focus();
                    }}
                  >
                    {prompt}
                  </button>
                ))}
              </div>
            </div>
          ) : (
            messages.map((msg) => {
              const isUser = msg.role === "user";
              const isError = msg.role === "error";

              if (isUser) {
                return (
                  <div key={msg.id} className="msg-user-row">
                    <article className="msg-user-card">
                      {msg.targets && msg.targets.length > 0 && (
                        <div className="team-user-targets">
                          {msg.targets.map((target) => (
                            <span
                              key={target}
                              className={`team-target-pill mono ${botToneClass(target)}`}
                            >
                              → @{target}
                            </span>
                          ))}
                        </div>
                      )}
                      <FormattedMessageContent content={msg.content} />
                    </article>
                  </div>
                );
              }

              const toneId = msg.evidence_bot_id ?? msg.sender;

              return (
                <article
                  key={msg.id}
                  className={`msg-assistant ${
                    isError ? "team-msg-error" : ""
                  }`}
                >
                  <div className="team-msg-meta">
                    <span
                      className={`team-msg-avatar mono ${
                        isError ? "team-tone-error" : botToneClass(toneId)
                      }`}
                      aria-hidden="true"
                    >
                      {getInitials(msg.sender_name)}
                    </span>
                    <span className="team-msg-sender">{msg.sender_name}</span>
                    {msg.evidence_bot_id && (
                      <button
                        type="button"
                        className="team-open-bot-btn mono"
                        onClick={() => onOpenBot(msg.evidence_bot_id!)}
                      >
                        Open {msg.sender_name}
                      </button>
                    )}
                  </div>
                  <FormattedMessageContent content={msg.content} />
                  {msg.approval_token && msg.evidence_bot_id && (
                    <div className="team-approval-action">
                      <button
                        type="button"
                        className="btn-xs btn-ghost team-approval-btn"
                        onClick={() => onOpenBot(msg.evidence_bot_id!)}
                      >
                        <ShieldAlert
                          size={12}
                          strokeWidth={1.7}
                          aria-hidden="true"
                        />
                        <span>Review approval in {msg.sender_name}</span>
                      </button>
                    </div>
                  )}
                </article>
              );
            })
          )}

          {sending && (
            <div className="msg-thinking">
              <Loader2
                size={14}
                strokeWidth={1.8}
                className="spin-icon"
                aria-hidden="true"
              />
              <span>Routing…</span>
            </div>
          )}

          <div ref={scrollEndRef} />
        </div>
      </div>

      <div className="composer-dock">
        <div className="team-composer-wrap">
          {mentionMatch && mentionCandidates.length > 0 && (
            <div
              className="mention-popover"
              role="listbox"
              aria-label="Mention a bot"
            >
              {mentionCandidates.map((bot, idx) => (
                <button
                  key={bot.id}
                  type="button"
                  role="option"
                  aria-selected={idx === activeIdx}
                  className={`mention-option ${
                    idx === activeIdx ? "mention-option-active" : ""
                  }`}
                  onMouseDown={(e) => {
                    e.preventDefault();
                    insertMention(bot.id);
                  }}
                >
                  <span
                    className={`team-msg-avatar mono ${botToneClass(bot.id)}`}
                    aria-hidden="true"
                  >
                    {getInitials(bot.name)}
                  </span>
                  <span className="mention-option-main">
                    <span className="mention-option-top">
                      <span className="mention-option-handle mono">
                        @{bot.id}
                      </span>
                      <span className="mention-option-name">{bot.name}</span>
                      {bot.role === "lead" && (
                        <span className="bot-lead-tag">Lead</span>
                      )}
                    </span>
                    {bot.description && (
                      <span className="mention-option-desc">
                        {bot.description}
                      </span>
                    )}
                  </span>
                </button>
              ))}
            </div>
          )}

          <form
            className="composer-card"
            onSubmit={(e) => {
              e.preventDefault();
              submit();
            }}
          >
            <textarea
              ref={textareaRef}
              id="team-room-composer"
              name="teamMessage"
              className="composer-input"
              rows={2}
              placeholder="Message Team Room… type @ to mention a bot"
              value={draft}
              disabled={sending}
              onChange={(e) => {
                setDraft(e.target.value);
                setCursor(e.target.selectionStart ?? e.target.value.length);
              }}
              onClick={(e) => {
                setCursor(e.currentTarget.selectionStart ?? draft.length);
              }}
              onKeyDown={(e) => {
                if (mentionMatch && mentionCandidates.length > 0) {
                  if (e.key === "ArrowDown") {
                    e.preventDefault();
                    setActiveIdx(
                      (prev) => (prev + 1) % mentionCandidates.length,
                    );
                    return;
                  }
                  if (e.key === "ArrowUp") {
                    e.preventDefault();
                    setActiveIdx(
                      (prev) =>
                        (prev - 1 + mentionCandidates.length) %
                        mentionCandidates.length,
                    );
                    return;
                  }
                  if (e.key === "Tab" || e.key === "Enter") {
                    e.preventDefault();
                    insertMention(mentionCandidates[activeIdx].id);
                    return;
                  }
                }
                if (e.key === "Enter" && !e.shiftKey) {
                  e.preventDefault();
                  submit();
                }
              }}
            />
            <div className="composer-footer">
              <div className="composer-footer-left">
                {draftTargets.length > 0 && (
                  <div
                    className="team-composer-targets"
                    aria-label="Routing target"
                  >
                    {draftTargets.map((target) => (
                      <span
                        key={target}
                        className={`team-target-pill mono ${botToneClass(target)}`}
                      >
                        → @{target}
                      </span>
                    ))}
                  </div>
                )}
                <span className="composer-hint">
                  Enter to send · Shift+Enter newline
                </span>
              </div>
              <button
                type="submit"
                className="composer-send-btn"
                disabled={sending || !draft.trim()}
                aria-label="Send Team Room message"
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
        </div>
      </div>
    </main>
  );
}
