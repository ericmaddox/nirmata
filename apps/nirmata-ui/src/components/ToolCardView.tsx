import { useState } from "react";
import type { ToolCard } from "../types";
import { copyToClipboard, formatDisplayPath } from "../utils";

interface ToolCardViewProps {
  card: ToolCard;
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

export function ToolCardView({ card }: ToolCardViewProps) {
  const [expanded, setExpanded] = useState(
    card.status === "running" || card.status === "error" || card.status === "denied",
  );
  const [copiedHash, setCopiedHash] = useState<string | null>(null);

  const handleCopySha = async (sha: string) => {
    const ok = await copyToClipboard(sha);
    if (ok) {
      setCopiedHash(sha);
      window.setTimeout(() => {
        setCopiedHash((prev) => (prev === sha ? null : prev));
      }, 1500);
    }
  };

  const argv = extractArgv(card.args);

  return (
    <div className={`tool-card tool-status-${card.status}`}>
      <button
        type="button"
        className="tool-card-header"
        onClick={() => setExpanded((prev) => !prev)}
        aria-expanded={expanded}
      >
        <span className="tool-chevron">{expanded ? "▾" : "▸"}</span>
        <span className="tool-name mono">{card.tool_name}</span>
        <span className={`risk-badge risk-${card.risk_class}`}>{card.risk_class}</span>
        <span className={`tool-status-badge status-pill-${card.status}`}>
          {card.status}
        </span>
        {card.exit_code !== null && (
          <span
            className={`exit-code mono ${card.exit_code === 0 ? "exit-ok" : "exit-err"}`}
          >
            exit {card.exit_code}
          </span>
        )}
        {card.changed_files.length > 0 && (
          <span className="changed-count mono">
            {card.changed_files.length} file{card.changed_files.length === 1 ? "" : "s"}
          </span>
        )}
      </button>

      {expanded && (
        <div className="tool-card-body">
          {argv && argv.length > 0 && (
            <div className="tool-section">
              <div className="tool-section-label">ARGV</div>
              <pre className="code-block mono">{argv.join(" ")}</pre>
            </div>
          )}

          <div className="tool-section">
            <div className="tool-section-label">ARGUMENTS</div>
            <pre className="code-block mono">{formatJson(card.args)}</pre>
          </div>

          {card.output !== null && card.output.length > 0 && (
            <div className="tool-section">
              <div className="tool-section-label">OUTPUT</div>
              <pre className="code-block code-output mono">{card.output}</pre>
            </div>
          )}

          {card.changed_files.length > 0 && (
            <div className="tool-section">
              <div className="tool-section-label">CHANGED FILES (SHA-256)</div>
              <div className="changed-files-list">
                {card.changed_files.map((file) => {
                  const isCopied = copiedHash === file.sha256;
                  return (
                    <div key={`${file.path}:${file.sha256}`} className="changed-file-row">
                      <span className="changed-file-path mono" title={file.path}>
                        {formatDisplayPath(file.path)}
                      </span>
                      <div className="changed-file-hash-group">
                        <span className="changed-file-hash mono" title={file.sha256}>
                          {file.sha256.slice(0, 16)}…
                        </span>
                        <button
                          type="button"
                          className={`copy-hash-btn ${isCopied ? "copy-hash-copied" : ""}`}
                          onClick={() => void handleCopySha(file.sha256)}
                          title={`Copy full SHA-256: ${file.sha256}`}
                        >
                          {isCopied ? "Copied" : "Copy SHA-256"}
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
