import { ChevronRight, Loader2 } from "lucide-react";
import type { ToolActivityRun } from "../toolActivity";
import type { PendingApproval } from "../types";
import { ToolCardView } from "./ToolCardView";

interface ToolActivityGroupProps {
  run: ToolActivityRun;
  currentBotName?: string;
  botNames?: Record<string, string>;
  approvalsByCardId: Record<string, PendingApproval>;
  resolvingToken: string | null;
  onApprove: (tokenId: string, remember?: "allow") => void;
  onDeny: (tokenId: string, remember?: "block") => void;
}

/**
 * Renders one run's tool & handoff activity inline inside the transcript at the
 * turn that produced it.
 *
 * - The parent header ("Worked for Xs · N tools/handoffs · status") starts collapsed,
 *   hiding normal tool/handoff rows as nested children until expanded.
 * - Exception rows (approval requests, denials, errors, repaired calls, malformed
 *   handoffs) render expanded inside the same visually contained run group so they
 *   are immediately visible without expanding the header, anchored at this run's
 *   exact position in history.
 */
export function ToolActivityGroup({
  run,
  currentBotName,
  botNames,
  approvalsByCardId,
  resolvingToken,
  onApprove,
  onDeny,
}: ToolActivityGroupProps) {
  return (
    <div
      className={`activity-run-group ${
        run.exceptionCards.length > 0 ? "activity-run-has-exceptions" : ""
      }`}
      data-run-id={run.id}
    >
      {run.collapsibleCards.length > 0 ? (
        <details className="activity-group">
          <summary className="activity-group-summary">
            <span className="disclosure-chevron" aria-hidden="true">
              <ChevronRight size={14} strokeWidth={1.7} />
            </span>
            {run.isRunning && (
              <Loader2
                size={13}
                strokeWidth={1.8}
                className="spin-icon activity-running-icon"
                aria-hidden="true"
              />
            )}
            <span className="activity-group-label tabular">{run.headerText}</span>
          </summary>

          <div className="activity-group-children">
            {run.collapsibleCards.map((card) => (
              <ToolCardView
                key={card.id}
                card={card}
                defaultExpanded={false}
                currentBotName={currentBotName}
                botNames={botNames}
              />
            ))}
          </div>
        </details>
      ) : (
        <div className="activity-group-summary-static">
          {run.isRunning && (
            <Loader2
              size={13}
              strokeWidth={1.8}
              className="spin-icon activity-running-icon"
              aria-hidden="true"
            />
          )}
          <span className="activity-group-label tabular">{run.headerText}</span>
        </div>
      )}

      {run.exceptionCards.length > 0 && (
        <div
          className="activity-run-exceptions"
          aria-label="Run exceptions"
        >
          {run.exceptionCards.map((card) => (
            <ToolCardView
              key={card.id}
              card={card}
              defaultExpanded={true}
              currentBotName={currentBotName}
              botNames={botNames}
              pendingApproval={approvalsByCardId[card.id]}
              resolvingToken={resolvingToken}
              onApprove={onApprove}
              onDeny={onDeny}
            />
          ))}
        </div>
      )}
    </div>
  );
}
