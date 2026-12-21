import { useEffect, useMemo, useRef, useState } from "react";
import { ArrowUp, RotateCcw, Users } from "lucide-react";
import type { BotSummary, TeamRoomMessage } from "../types";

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
        <div className="chat-header-info">
          <div className="chat-header-title-row">
            <Users size={15} strokeWidth={1.7} aria-hidden="true" />
            <h2 className="chat-header-name">Team Room</h2>
            <span className="bot-lead-tag mono">{bots.length} agents</span>
          </div>
          <p className="chat-header-desc">
            Use <span className="mono">@bot</span> to route directly to any
            teammate, or send normally for Coordinator.
          </p>
        </div>
        <div className="chat-header-actions">
          <button
            type="button"
            className="header-pill-btn"
            onClick={onReset}
            disabled={sending || messages.length === 0}
            title="Clear Team Room history"
          >
            <RotateCcw size={12} strokeWidth={1.7} aria-hidden="true" />
            <span>Reset</span>
          </button>
        </div>
      </header>

      {errorMessage && (
        <div className="error-banner" role="alert">
          <span>{errorMessage}</span>
          <button type="button" onClick={onDismissError}>
            Dismiss
          </button>
        </div>
      )}

      <div className="chat-messages">
        {messages.length === 0 ? (
          <div className="chat-empty">
            <Users size={24} strokeWidth={1.4} aria-hidden="true" />
            <h3>One thread for your whole team</h3>
            <p>
              Mention <span className="mono">@forge</span>,{" "}
              <span className="mono">@scout</span>, or{" "}
              <span className="mono">@loom</span> to dispatch directly without
              switching tabs.
            </p>
            <div className="team-starter-list">
              {STARTER_PROMPTS.map((prompt) => (
                <button
                  key={prompt}
                  type="button"
                  className="header-pill-btn"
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
            return (
              <div
                key={msg.id}
                className={`chat-bubble ${
                  isUser
                    ? "chat-bubble-user"
                    : isError
                      ? "chat-bubble-error"
                      : "chat-bubble-assistant"
                }`}
              >
                <div className="team-msg-meta">
                  <span className="team-msg-avatar mono" aria-hidden="true">
                    {isUser ? "Y" : getInitials(msg.sender_name)}
                  </span>
                  <span className="team-msg-sender">{msg.sender_name}</span>
                  {msg.targets && msg.targets.length > 0 && (
                    <span className="team-msg-targets mono">
                      → {msg.targets.map((t) => `@${t}`).join(", ")}
                    </span>
                  )}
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
                <div className="chat-bubble-body">{msg.content}</div>
                {msg.approval_token && msg.evidence_bot_id && (
                  <button
                    type="button"
                    className="header-pill-btn"
                    style={{ marginTop: 8 }}
                    onClick={() => onOpenBot(msg.evidence_bot_id!)}
                  >
                    Review approval in {msg.sender_name}
                  </button>
                )}
              </div>
            );
          })
        )}
        {sending && (
          <div className="chat-bubble chat-bubble-assistant">
            <span className="mono" style={{ opacity: 0.7 }}>
              Routing…
            </span>
          </div>
        )}
        <div ref={scrollEndRef} />
      </div>

      <div className="chat-composer-wrap" style={{ position: "relative" }}>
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
                <span className="mono">@{bot.id}</span>
                <span className="mention-option-name">{bot.name}</span>
              </button>
            ))}
          </div>
        )}

        <div className="chat-composer">
          <textarea
            ref={textareaRef}
            className="chat-input"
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
                  setActiveIdx((prev) => (prev + 1) % mentionCandidates.length);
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
          <button
            type="button"
            className="chat-send-btn"
            onClick={submit}
            disabled={sending || !draft.trim()}
            aria-label="Send Team Room message"
          >
            <ArrowUp size={15} strokeWidth={2} aria-hidden="true" />
          </button>
        </div>
      </div>
    </main>
  );
}
