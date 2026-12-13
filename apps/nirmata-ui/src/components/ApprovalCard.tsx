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
          <span className="approval-pill">APPROVAL REQUIRED</span>
          <span className="approval-tool mono">{approval.tool_name}</span>
        </div>
        <span className="approval-token mono" title={approval.token_id}>
          token:{approval.token_id.slice(0, 12)}
        </span>
      </div>

      <p className="approval-reason">{approval.reason}</p>

      {approval.is_repaired && (
        <div className="repaired-warning">
          <strong>JSON REPAIR APPLIED:</strong> The model emitted malformed JSON
          arguments that were repaired before policy binding. Inspect the exact
          bound values below before approving.
        </div>
      )}

      {approval.argv && approval.argv.length > 0 && (
        <div className="approval-section">
          <div className="tool-section-label">BOUND ARGV</div>
          <pre className="code-block mono">{approval.argv.join(" ")}</pre>
        </div>
      )}

      {approval.resolved_paths.length > 0 && (
        <div className="approval-section">
          <div className="tool-section-label">RESOLVED PATHS</div>
          <ul className="resolved-paths-list mono">
            {approval.resolved_paths.map((p) => (
              <li key={p} title={p}>
                {formatDisplayPath(p)}
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="approval-section">
        <div className="tool-section-label">BOUND ARGUMENTS</div>
        <pre className="code-block mono">{formatJson(approval.raw_args)}</pre>
      </div>

      <div className="approval-actions">
        <button
          type="button"
          className="btn-approve"
          disabled={busy}
          onClick={() => onApprove(approval.token_id)}
        >
          {busy ? "Working…" : "Approve & Execute"}
        </button>
        <button
          type="button"
          className="btn-deny"
          disabled={busy}
          onClick={() => onDeny(approval.token_id)}
        >
          Deny
        </button>
      </div>
    </section>
  );
}
