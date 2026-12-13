import { useEffect, useRef, useState } from "react";
import type { BotSessionResponse, BotSummary } from "../types";
import { ApprovalCard } from "./ApprovalCard";
import { ToolCardView } from "./ToolCardView";

interface CenterChatProps {
  bot: BotSummary | null;
  session: BotSessionResponse | null;
  sending: boolean;
  resolvingToken: string | null;
  errorMessage: string | null;
  onDismissError: () => void;
  onSendMessage: (message: string) => void;
  onApprove: (tokenId: string) => void;
  onDeny: (tokenId: string) => void;
}

export function CenterChat({
  bot,
  session,
  sending,
  resolvingToken,
  errorMessage,
  onDismissError,
  onSendMessage,
  onApprove,
  onDeny,
}: CenterChatProps) {
  const [input, setInput] = useState("");
  const scrollRef = useRef<HTMLDivElement | null>(null);

  const messages = session?.messages ?? [];
  const toolCards = session?.tool_cards ?? [];
  const pendingApprovals = session?.pending_approvals ?? [];
  const status = session?.status ?? bot?.status ?? "idle";

  const isKilled = status === "killed";
  const isWaitingApproval = status === "waiting_approval" || pendingApprovals.length > 0;
  const inputDisabled = !bot || isKilled || isWaitingApproval || sending;

  useEffect(() => {
    const el = scrollRef.current;
    if (el) {
      el.scrollTop = el.scrollHeight;
    }
  }, [messages.length, toolCards.length, pendingApprovals.length, bot?.id]);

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
              <span className={`status-dot status-${status}`} />
              <span className="mono status-label-lg">{status}</span>
            </div>
          </>
        ) : (
          <div className="chat-header-left">
            <h1 className="chat-bot-name">No Bot Selected</h1>
          </div>
        )}
      </div>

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
          Bot has been terminated by kill switch. Further prompts and tool
          executions are blocked.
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
              pendingApprovals.length === 0 && (
                <div className="transcript-empty">
                  Session ready for <strong>{bot.name}</strong> ({bot.model}).
                  Send a prompt below.
                </div>
              )}

            {messages.map((msg, idx) => {
              if (msg.role === "tool") {
                // Tool results are surfaced richly in the inline ToolCardView items.
                return null;
              }
              const hasText = Boolean(msg.content && msg.content.trim().length > 0);
              const hasToolCalls = Boolean(msg.tool_calls && msg.tool_calls.length > 0);
              if (!hasText && !hasToolCalls) {
                return null;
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
                  {hasText && <div className="msg-content">{msg.content}</div>}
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

            {sending && (
              <div className="working-indicator mono">
                <span className="status-dot status-working" />
                Running turn on local model…
              </div>
            )}
          </>
        )}
      </div>

      <form className="chat-composer" onSubmit={handleSubmit}>
        <textarea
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
                ? "Bot is killed — input disabled"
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
