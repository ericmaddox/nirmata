import { ChevronRight, Loader2 } from "lucide-react";
import type { ToolActivityRun } from "../toolActivity";
import { ToolCardView } from "./ToolCardView";

interface ToolActivityGroupProps {
  run: ToolActivityRun;
  currentBotName?: string;
  botNames?: Record<string, string>;
}

/**
 * Renders one run's tool & handoff activity under a single default-collapsed header
 * ("Worked for Xs · N handoffs · all verified").
 *
 * Exception cards (approval requests, denials, errors, repaired tool calls, and
 * malformed handoffs) always render visibly and expanded outside the collapsed
 * disclosure so operators never miss critical moments.
 */
export function ToolActivityGroup({
  run,
  currentBotName,
  botNames,
}: ToolActivityGroupProps) {
  return (
    <div className="activity-run">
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

          <div className="activity-group-body">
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
        <div className="activity-exceptions" aria-label="Activity exceptions">
          {run.exceptionCards.map((card) => (
            <ToolCardView
              key={card.id}
              card={card}
              defaultExpanded={true}
              currentBotName={currentBotName}
              botNames={botNames}
            />
          ))}
        </div>
      )}
    </div>
  );
}
