import { useEffect, useRef, useState } from "react";
import { ArrowLeft, FileText, Maximize2, MessageSquarePlus, Minimize2, RefreshCw } from "lucide-react";
import type { BotPageContentResponse, BotPageEntry } from "../types";

interface PagesTabProps {
  botId: string | null;
  onListPages: (botId: string) => Promise<{ pages: BotPageEntry[] }>;
  onGetPageContent: (
    botId: string,
    path: string,
  ) => Promise<BotPageContentResponse>;
  onAskAboutPage?: (path: string) => void;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

/** Wraps HTML/SVG artifact content with a strict CSP meta tag before rendering inside a
 *  sandboxed iframe (`sandbox="allow-scripts"` — no `allow-same-origin`, no parent DOM access). */
function buildSandboxedHtmlSrcDoc(kind: string, content: string): string {
  const csp =
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; form-action 'none'; base-uri 'none';";
  if (kind === "svg") {
    return `<!doctype html><html><head><meta http-equiv="Content-Security-Policy" content="${csp}"><style>body{margin:16px;background:#111318;display:flex;justify-content:center;}</style></head><body>${content}</body></html>`;
  }
  return `<!doctype html><html><head><meta http-equiv="Content-Security-Policy" content="${csp}"></head><body>${content}</body></html>`;
}

export function PagesTab({
  botId,
  onListPages,
  onGetPageContent,
  onAskAboutPage,
}: PagesTabProps) {
  const [pages, setPages] = useState<BotPageEntry[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<BotPageContentResponse | null>(null);
  const [fullscreen, setFullscreen] = useState(false);
  const activeBotIdRef = useRef<string | null>(botId);
  const requestGenRef = useRef(0);

  activeBotIdRef.current = botId;

  const isCurrentRequest = (reqGen: number, reqBotId: string) =>
    requestGenRef.current === reqGen && activeBotIdRef.current === reqBotId;

  const refresh = async (targetBotId: string) => {
    const reqGen = ++requestGenRef.current;
    setLoading(true);
    setError(null);
    try {
      const res = await onListPages(targetBotId);
      if (!isCurrentRequest(reqGen, targetBotId)) return;
      setPages(res.pages);
    } catch (err) {
      if (!isCurrentRequest(reqGen, targetBotId)) return;
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      if (isCurrentRequest(reqGen, targetBotId)) {
        setLoading(false);
      }
    }
  };

  useEffect(() => {
    activeBotIdRef.current = botId;
    requestGenRef.current += 1;
    setSelected(null);
    setFullscreen(false);
    setError(null);
    if (botId) {
      void refresh(botId);
    } else {
      setPages([]);
      setLoading(false);
    }
  }, [botId]);

  const openPage = async (path: string) => {
    if (!botId) return;
    const reqBotId = botId;
    const reqGen = ++requestGenRef.current;
    setLoading(true);
    setError(null);
    try {
      const doc = await onGetPageContent(reqBotId, path);
      if (!isCurrentRequest(reqGen, reqBotId)) return;
      setSelected(doc);
    } catch (err) {
      if (!isCurrentRequest(reqGen, reqBotId)) return;
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      if (isCurrentRequest(reqGen, reqBotId)) {
        setLoading(false);
      }
    }
  };

  if (!botId) {
    return (
      <div className="workbench-empty">
        Select an agent to browse its workspace Pages.
      </div>
    );
  }

  if (selected) {
    const isRich = selected.kind === "html" || selected.kind === "svg";
    return (
      <div
        className={`pages-viewer ${fullscreen ? "pages-viewer-fullscreen" : ""}`}
      >
        <div className="pages-toolbar">
          <button
            type="button"
            className="header-pill-btn"
            onClick={() => {
              setSelected(null);
              setFullscreen(false);
            }}
          >
            <ArrowLeft size={12} strokeWidth={1.7} aria-hidden="true" />
            <span>Pages</span>
          </button>
          <span className="pages-current-path mono" title={selected.path}>
            {selected.path}
          </span>
          <div className="pages-toolbar-actions">
            {onAskAboutPage && (
              <button
                type="button"
                className="header-pill-btn"
                onClick={() => onAskAboutPage(selected.path)}
                title="Reference this page in chat composer"
              >
                <MessageSquarePlus size={12} strokeWidth={1.7} aria-hidden="true" />
                <span>Ask</span>
              </button>
            )}
            <button
              type="button"
              className="header-pill-btn"
              onClick={() => setFullscreen((v) => !v)}
              title={fullscreen ? "Exit fullscreen" : "Expand fullscreen"}
            >
              {fullscreen ? (
                <Minimize2 size={12} strokeWidth={1.7} aria-hidden="true" />
              ) : (
                <Maximize2 size={12} strokeWidth={1.7} aria-hidden="true" />
              )}
            </button>
          </div>
        </div>
        {error && <div className="error-banner">{error}</div>}
        {isRich ? (
          <iframe
            className="pages-sandbox-frame"
            title={`Sandboxed preview of ${selected.path}`}
            sandbox="allow-scripts"
            srcDoc={buildSandboxedHtmlSrcDoc(selected.kind, selected.content)}
          />
        ) : (
          <pre className="code-surface mono pages-code-view">
            {selected.content}
          </pre>
        )}
      </div>
    );
  }

  return (
    <div className="pages-list-wrap">
      <div className="pages-toolbar">
        <span className="mono" style={{ fontSize: 11, opacity: 0.75 }}>
          Workspace Artifacts ({pages.length})
        </span>
        <button
          type="button"
          className="header-pill-btn"
          disabled={loading}
          onClick={() => void refresh(botId)}
        >
          <RefreshCw size={12} strokeWidth={1.7} aria-hidden="true" />
          <span>Refresh</span>
        </button>
      </div>
      {error && <div className="error-banner">{error}</div>}
      {pages.length === 0 ? (
        <div className="workbench-empty">
          No workspace pages yet (.md, .html, .svg, .json, .txt, .py).
        </div>
      ) : (
        <div className="pages-list">
          {pages.map((p) => (
            <button
              key={p.path}
              type="button"
              className="pages-item"
              onClick={() => void openPage(p.path)}
            >
              <FileText size={13} strokeWidth={1.6} aria-hidden="true" />
              <span className="pages-item-path mono">{p.path}</span>
              <span className="pages-kind-badge mono">{p.kind}</span>
              <span className="pages-size tabular">
                {formatBytes(p.size_bytes)}
              </span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
