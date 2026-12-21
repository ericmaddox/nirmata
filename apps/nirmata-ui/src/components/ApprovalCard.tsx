import { AlertTriangle, ShieldAlert } from "lucide-react";
import type { PendingApproval } from "../types";
import { formatDisplayPath } from "../utils";

interface ApprovalCardProps {
  approval: PendingApproval;
  resolvingToken: string | null;
  onApprove: (tokenId: string, remember?: "allow") => void;
  onDeny: (tokenId: string, remember?: "block") => void;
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
            Arguments were extracted or repaired from model output prior to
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

        {Boolean(approval.raw_args) &&
          typeof approval.raw_args === "object" &&
          !Array.isArray(approval.raw_args) && (() => {
            const ra = approval.raw_args as Record<string, unknown>;
            const interp =
              typeof ra.interpreter === "string" ? ra.interpreter : null;
            const scriptPath =
              typeof ra.script_path === "string" && ra.script_path.trim()
                ? ra.script_path.trim()
                : null;
            const code =
              typeof ra.code === "string" && ra.code.trim() ? ra.code : null;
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
                  <div className="approval-kv-row">
                    <span className="approval-kv-key">Code</span>
                    <pre className="code-surface mono approval-kv-val">
                      {code}
                    </pre>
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
          className="btn-ghost"
          disabled={busy}
          title={`Always allow exact target '${approval.tool_name}' for this bot`}
          onClick={() => onApprove(approval.token_id, "allow")}
        >
          Always allow
        </button>
        <button
          type="button"
          className="btn-ghost approval-deny-btn"
          disabled={busy}
          onClick={() => onDeny(approval.token_id)}
        >
          Deny
        </button>
        <button
          type="button"
          className="btn-ghost approval-deny-btn"
          disabled={busy}
          title={`Block exact target '${approval.tool_name}' for this bot (overrides Turbo)`}
          onClick={() => onDeny(approval.token_id, "block")}
        >
          Block
        </button>
      </div>
    </section>
  );
}
