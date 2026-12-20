import { useEffect, useState } from "react";
import {
  AlertTriangle,
  ArrowUpRight,
  Check,
  ChevronRight,
  Clock,
  Copy,
  FileCode2,
  Globe,
  Loader2,
  Search,
  ShieldAlert,
  Terminal,
  X,
} from "lucide-react";
import {
  exceptionBadgeLabel,
  formatBotDisplayName,
  formatToolActionSummary,
  parseHandoffCard,
} from "../toolActivity";
import type { PendingApproval, ToolCard } from "../types";
import { copyToClipboard, formatDisplayPath } from "../utils";

interface ToolCardViewProps {
  card: ToolCard;
  defaultExpanded?: boolean;
  currentBotName?: string;
  botNames?: Record<string, string>;
  pendingApproval?: PendingApproval;
  resolvingToken?: string | null;
  onApprove?: (tokenId: string) => void;
  onDeny?: (tokenId: string) => void;
}

function extractArgv(args: unknown): string[] | null {
  if (!args || typeof args !== "object") {
    return null;
  }
  const obj = args as Record<string, unknown>;
  if (Array.isArray(obj.argv) && obj.argv.every((v) => typeof v === "string")) {
    return obj.argv as string[];
  }
  if (typeof obj.program === "string") {
    const rest =
      Array.isArray(obj.args) && obj.args.every((v) => typeof v === "string")
        ? (obj.args as string[])
        : [];
    return [obj.program, ...rest];
  }
  return null;
}

function formatJson(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

function ToolKindIcon({ toolName }: { toolName: string }) {
  const lower = toolName.toLowerCase();
  if (lower === "handoff") {
    return <ArrowUpRight size={14} strokeWidth={1.6} className="tool-kind-icon" />;
  }
  if (
    lower.includes("shell") ||
    lower.includes("exec") ||
    lower.includes("cmd") ||
    lower.includes("run") ||
    lower.includes("bash") ||
    lower.includes("term")
  ) {
    return <Terminal size={14} strokeWidth={1.6} className="tool-kind-icon" />;
  }
  if (
    lower.includes("web") ||
    lower.includes("http") ||
    lower.includes("fetch") ||
    lower.includes("browser") ||
    lower.includes("url")
  ) {
    return <Globe size={14} strokeWidth={1.6} className="tool-kind-icon" />;
  }
  if (
    lower.includes("search") ||
    lower.includes("grep") ||
    lower.includes("find") ||
    lower.includes("glob")
  ) {
    return <Search size={14} strokeWidth={1.6} className="tool-kind-icon" />;
  }
  return <FileCode2 size={14} strokeWidth={1.6} className="tool-kind-icon" />;
}

function ToolStatusIcon({
  status,
  malformed,
}: {
  status: ToolCard["status"];
  malformed?: boolean;
}) {
  if (malformed) {
    return (
      <span className="tool-status-icon status-icon-amber" title="Malformed summary">
        <AlertTriangle size={13} strokeWidth={1.8} />
      </span>
    );
  }
  switch (status) {
    case "completed":
      return (
        <span className="tool-status-icon status-icon-ok" title="Completed">
          <Check size={13} strokeWidth={1.8} />
        </span>
      );
    case "running":
      return (
        <span className="tool-status-icon status-icon-running" title="Running">
          <Loader2 size={13} strokeWidth={1.8} className="spin-icon" />
        </span>
      );
    case "needs_approval":
      return (
        <span className="tool-status-icon status-icon-amber" title="Needs approval">
          <Clock size={13} strokeWidth={1.8} />
        </span>
      );
    case "denied":
    case "error":
      return (
        <span className="tool-status-icon status-icon-err" title={status}>
          <X size={13} strokeWidth={1.8} />
        </span>
      );
    default:
      return (
        <span className="tool-status-icon status-icon-muted" title={status}>
          <Clock size={13} strokeWidth={1.8} />
        </span>
      );
  }
}

export function ToolCardView({
  card,
  defaultExpanded = false,
  currentBotName,
  botNames,
  pendingApproval,
  resolvingToken,
  onApprove,
  onDeny,
}: ToolCardViewProps) {
  const [expanded, setExpanded] = useState(defaultExpanded);
  const [copiedHash, setCopiedHash] = useState<string | null>(null);

  useEffect(() => {
    setExpanded(defaultExpanded);
  }, [defaultExpanded]);

  const handleCopySha = async (sha: string) => {
    const ok = await copyToClipboard(sha);
    if (ok) {
      setCopiedHash(sha);
      window.setTimeout(() => {
        setCopiedHash((prev) => (prev === sha ? null : prev));
      }, 1500);
    }
  };

  const handoff = parseHandoffCard(card, currentBotName, botNames);
  const argv = extractArgv(card.args) ?? pendingApproval?.argv ?? null;
  const plainToolLine = handoff
    ? null
    : formatToolActionSummary(card, formatDisplayPath);
  const isStalePending =
    !pendingApproval &&
    (card.status === "needs_approval" || handoff?.status === "pending");
  const badge = isStalePending
    ? "Expired approval"
    : exceptionBadgeLabel(card, pendingApproval);
  const badgeTone =
    card.status === "denied" || card.status === "error" || handoff?.status === "failed"
      ? "tool-badge-err"
      : "tool-badge-warn";
  const approvalBusy = Boolean(
    pendingApproval && resolvingToken === pendingApproval.token_id,
  );
  const plainExceptionMessage =
    !handoff && !pendingApproval && (card.status === "denied" || card.status === "error")
      ? card.output
      : null;

  const rawEvidenceBlocks = (
    <>
      {argv && argv.length > 0 && (
        <div className="tool-section">
          <div className="tool-section-label">Command</div>
          <pre className="code-surface mono">{argv.join(" ")}</pre>
        </div>
      )}

      <div className="tool-section">
        <div className="tool-section-label">Arguments</div>
        <pre className="code-surface mono">{formatJson(card.args)}</pre>
      </div>

      {card.output !== null && card.output.length > 0 && (
        <div className="tool-section">
          <div className="tool-section-label">Output</div>
          <pre className="code-surface code-output mono">{card.output}</pre>
        </div>
      )}
    </>
  );

  return (
    <details
      className={`tool-card tool-status-${card.status} ${
        handoff?.summaryIsMalformed ? "tool-card-malformed" : ""
      }`}
      open={expanded}
      onToggle={(e) => setExpanded(e.currentTarget.open)}
    >
      <summary className="tool-card-header">
        <div className="tool-header-left">
          <span className="disclosure-chevron" aria-hidden="true">
            <ChevronRight size={14} strokeWidth={1.7} />
          </span>
          <ToolKindIcon toolName={card.tool_name} />
          {handoff ? (
            <span
              className="handoff-row-summary"
              title={`${handoff.fromBot} → ${handoff.toBot}: ${handoff.assignment} · ${handoff.status}`}
            >
              <span className="handoff-route">
                {handoff.fromBot} → {handoff.toBot}:
              </span>{" "}
              <span className="handoff-assignment">{handoff.assignment}</span>
              <span className="handoff-sep" aria-hidden="true">
                {" "}
                ·{" "}
              </span>
              <span
                className={`handoff-status-text handoff-status-${handoff.status}`}
              >
                {handoff.status}
              </span>
            </span>
          ) : (
            <span className="tool-plain-summary" title={plainToolLine ?? card.tool_name}>
              {plainToolLine}
            </span>
          )}
        </div>

        <div className="tool-header-right">
          {handoff?.evidenceTapeRef && (
            <span
              className="handoff-tape-ref mono"
              title={`Evidence tape: ${handoff.evidenceTapeRef}`}
            >
              {handoff.evidenceTapeRef}
            </span>
          )}
          {card.auto_approved && (
            <span
              className="tool-badge tool-badge-turbo mono"
              title="Automatically approved under Turbo mode inside the OS sandbox"
            >
              Turbo
            </span>
          )}
          {badge && <span className={`tool-badge ${badgeTone}`}>{badge}</span>}
          {card.exit_code !== null && card.exit_code !== 0 && (
            <span className="tool-meta-err mono tabular">
              exit {card.exit_code}
            </span>
          )}
          {card.changed_files.length > 0 && (
            <span className="tool-meta-quiet mono tabular">
              {card.changed_files.length}{" "}
              {card.changed_files.length === 1 ? "file" : "files"}
            </span>
          )}
          <ToolStatusIcon
            status={card.status}
            malformed={handoff?.summaryIsMalformed}
          />
        </div>
      </summary>

      <div className="tool-card-body">
        {pendingApproval && (
          <div className="tool-approval-panel">
            <div className="tool-approval-reason">
              <ShieldAlert
                size={14}
                strokeWidth={1.7}
                className="approval-icon"
                aria-hidden="true"
              />
              <span>
                <strong>
                  {formatBotDisplayName(pendingApproval.bot_id, botNames)} requires
                  approval for {pendingApproval.tool_name}:
                </strong>{" "}
                {pendingApproval.reason}
              </span>
            </div>

            {pendingApproval.is_repaired && (
              <div className="repaired-notice">
                <AlertTriangle size={14} strokeWidth={1.6} aria-hidden="true" />
                <span>
                  Arguments were extracted or repaired from model output prior
                  to policy binding. Verify the exact bound values below.
                </span>
              </div>
            )}

            {Boolean(pendingApproval.raw_args) &&
              typeof pendingApproval.raw_args === "object" &&
              !Array.isArray(pendingApproval.raw_args) && (() => {
                const ra = pendingApproval.raw_args as Record<string, unknown>;
                const interp =
                  typeof ra.interpreter === "string" ? ra.interpreter : null;
                const scriptPath =
                  typeof ra.script_path === "string" && ra.script_path.trim()
                    ? ra.script_path.trim()
                    : null;
                const code =
                  typeof ra.code === "string" && ra.code.trim()
                    ? ra.code
                    : null;
                const sha =
                  typeof ra.script_sha256 === "string" ? ra.script_sha256 : null;
                const timeoutMs =
                  typeof ra.timeout_ms === "number" ? ra.timeout_ms : null;
                const maxOutBytes =
                  typeof ra.max_output_bytes === "number"
                    ? ra.max_output_bytes
                    : null;
                const hasCaps =
                  Boolean(interp) ||
                  Boolean(scriptPath) ||
                  Boolean(sha) ||
                  timeoutMs !== null ||
                  maxOutBytes !== null;
                if (!hasCaps && !code) return null;
                return (
                  <>
                    {code && (
                      <div className="tool-section">
                        <div className="tool-section-label">Code</div>
                        <pre className="code-surface mono">{code}</pre>
                      </div>
                    )}
                    {hasCaps && (
                      <div className="approval-caps-grid mono">
                        {scriptPath && (
                          <div className="approval-cap-item" title={scriptPath}>
                            <span className="approval-cap-label">Script</span>
                            <span className="approval-cap-val">
                              {formatDisplayPath(scriptPath)}
                            </span>
                          </div>
                        )}
                        {interp && (
                          <div className="approval-cap-item" title={interp}>
                            <span className="approval-cap-label">Interpreter</span>
                            <span className="approval-cap-val">{interp}</span>
                          </div>
                        )}
                        {sha && (
                          <div className="approval-cap-item" title={sha}>
                            <span className="approval-cap-label">Script SHA-256</span>
                            <span className="approval-cap-val">{sha.slice(0, 16)}…</span>
                          </div>
                        )}
                        {timeoutMs !== null && (
                          <div className="approval-cap-item">
                            <span className="approval-cap-label">Timeout</span>
                            <span className="approval-cap-val">
                              {timeoutMs >= 1000
                                ? `${Math.round(timeoutMs / 1000)}s`
                                : `${timeoutMs}ms`}
                            </span>
                          </div>
                        )}
                        {maxOutBytes !== null && (
                          <div className="approval-cap-item">
                            <span className="approval-cap-label">Output cap</span>
                            <span className="approval-cap-val">
                              {maxOutBytes >= 1024
                                ? `${Math.round(maxOutBytes / 1024)} KiB`
                                : `${maxOutBytes} B`}
                            </span>
                          </div>
                        )}
                      </div>
                    )}
                  </>
                );
              })()}

            {pendingApproval.resolved_paths.length > 0 && (
              <div className="tool-section">
                <div className="tool-section-label">
                  {pendingApproval.resolved_paths.length === 1 ? "Path" : "Paths"}
                </div>
                <ul className="resolved-paths-list mono">
                  {pendingApproval.resolved_paths.map((p) => (
                    <li key={p} title={p}>
                      {formatDisplayPath(p)}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {onApprove && onDeny && (
              <div className="approval-actions">
                <button
                  type="button"
                  className="btn-primary approval-approve-btn"
                  disabled={approvalBusy}
                  onClick={() => onApprove(pendingApproval.token_id)}
                >
                  {approvalBusy ? "Executing…" : "Approve & execute"}
                </button>
                <button
                  type="button"
                  className="btn-ghost approval-deny-btn"
                  disabled={approvalBusy}
                  onClick={() => onDeny(pendingApproval.token_id)}
                >
                  Deny
                </button>
              </div>
            )}
          </div>
        )}

        {handoff && handoff.summaryIsMalformed && (
          <div className="handoff-malformed-banner" role="alert">
            <AlertTriangle size={14} strokeWidth={1.7} aria-hidden="true" />
            <span>
              {handoff.malformedToolName
                ? `Malformed summary: ${handoff.toBot} returned a raw tool call ("${handoff.malformedToolName}") instead of prose findings.`
                : handoff.summary}
            </span>
          </div>
        )}

        {handoff && handoff.summary && !handoff.summaryIsMalformed && (
          <div className="tool-section">
            <div className="tool-section-label">Summary</div>
            <div className="handoff-prose">{handoff.summary}</div>
          </div>
        )}

        {plainExceptionMessage && (
          <div className="handoff-prose">{plainExceptionMessage}</div>
        )}

        {defaultExpanded ? (
          <details className="tool-raw-json-disclosure">
            <summary className="tool-raw-json-summary">
              <span className="disclosure-chevron" aria-hidden="true">
                <ChevronRight size={13} strokeWidth={1.7} />
              </span>
              <span>Arguments &amp; output JSON</span>
            </summary>
            <div className="tool-raw-json-body">{rawEvidenceBlocks}</div>
          </details>
        ) : (
          rawEvidenceBlocks
        )}

        {card.changed_files.length > 0 && (
          <div className="tool-section">
            <div className="tool-section-label">Changed files</div>
            <div className="changed-files-list">
              {card.changed_files.map((file) => {
                const isCopied = copiedHash === file.sha256;
                return (
                  <div
                    key={`${file.path}:${file.sha256}`}
                    className="changed-file-row"
                  >
                    <span className="changed-file-path mono" title={file.path}>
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
                        className={`copy-icon-btn ${isCopied ? "copy-icon-copied" : ""}`}
                        onClick={() => void handleCopySha(file.sha256)}
                        title={`Copy full SHA-256: ${file.sha256}`}
                      >
                        {isCopied ? (
                          <>
                            <Check size={12} strokeWidth={1.8} />
                            <span>Copied</span>
                          </>
                        ) : (
                          <>
                            <Copy size={12} strokeWidth={1.6} />
                            <span>SHA-256</span>
                          </>
                        )}
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </div>
    </details>
  );
}
