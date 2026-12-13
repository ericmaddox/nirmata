import { AlertTriangle, ShieldAlert } from "lucide-react";
import type { PendingApproval } from "../types";
import { formatDisplayPath } from "../utils";

interface ApprovalCardProps {
  approval: PendingApproval;
  resolvingToken: string | null;
  onApprove: (tokenId: string) => void;
  onDeny: (tokenId: string) => void;
}

function formatJson(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

export function ApprovalCard({
  approval,
  resolvingToken,
  onApprove,
  onDeny,
}: ApprovalCardProps) {
  const busy = resolvingToken === approval.token_id;

  return (
    <section
      className="approval-card"
      aria-label={`Approval required for ${approval.tool_name}`}
    >
      <div className="approval-header">
        <div className="approval-title-group">
          <ShieldAlert
            size={15}
            strokeWidth={1.6}
            className="approval-icon"
            aria-hidden="true"
          />
          <span className="approval-title">Approval required</span>
          <span className="approval-sep" aria-hidden="true">
            ·
          </span>
          <span className="approval-tool mono">{approval.tool_name}</span>
        </div>
        <span className="approval-token mono tabular" title={approval.token_id}>
          {approval.token_id.slice(0, 10)}
        </span>
      </div>

      <p className="approval-reason">{approval.reason}</p>

      {approval.is_repaired && (
        <div className="repaired-notice">
          <AlertTriangle size={14} strokeWidth={1.6} aria-hidden="true" />
          <span>
            Model emitted malformed JSON arguments that were repaired prior to
            policy binding. Verify the exact bound values below.
          </span>
        </div>
      )}

      <div className="approval-kv-grid">
        {approval.argv && approval.argv.length > 0 && (
          <div className="approval-kv-row">
            <span className="approval-kv-key">Command</span>
            <pre className="code-surface mono approval-kv-val">
              {approval.argv.join(" ")}
            </pre>
          </div>
        )}

        {approval.resolved_paths.length > 0 && (
          <div className="approval-kv-row">
            <span className="approval-kv-key">
              {approval.resolved_paths.length === 1 ? "Path" : "Paths"}
            </span>
            <ul className="resolved-paths-list mono approval-kv-val">
              {approval.resolved_paths.map((p) => (
                <li key={p} title={p}>
                  {formatDisplayPath(p)}
                </li>
              ))}
            </ul>
          </div>
        )}

        <div className="approval-kv-row">
          <span className="approval-kv-key">Arguments</span>
          <pre className="code-surface mono approval-kv-val">
            {formatJson(approval.raw_args)}
          </pre>
        </div>
      </div>

      <div className="approval-actions">
        <button
          type="button"
          className="btn-primary approval-approve-btn"
          disabled={busy}
          onClick={() => onApprove(approval.token_id)}
        >
          {busy ? "Executing…" : "Approve & execute"}
        </button>
        <button
          type="button"
          className="btn-ghost approval-deny-btn"
          disabled={busy}
          onClick={() => onDeny(approval.token_id)}
        >
          Deny
        </button>
      </div>
    </section>
  );
}
