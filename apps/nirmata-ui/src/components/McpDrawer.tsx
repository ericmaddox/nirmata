import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  Check,
  Lock,
  Plug,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";
import type {
  BotMcpResponse,
  BotSummary,
  McpDiscoveredTool,
  McpServerStatus,
  PinMcpToolResponse,
} from "../types";

interface McpDrawerProps {
  activeBot: BotSummary | null;
  onGetBotMcp: (botId: string, discover?: boolean) => Promise<BotMcpResponse>;
  onPinBotMcpTool: (
    botId: string,
    server: string,
    toolName: string,
    schemaHash: string,
  ) => Promise<PinMcpToolResponse>;
  onClose: () => void;
}

function shortHash(hash: string): string {
  return hash.length > 14 ? `${hash.slice(0, 14)}…` : hash;
}

export function McpDrawer({
  activeBot,
  onGetBotMcp,
  onPinBotMcpTool,
  onClose,
}: McpDrawerProps) {
  const [servers, setServers] = useState<McpServerStatus[]>([]);
  const [loading, setLoading] = useState(false);
  const [discovering, setDiscovering] = useState(false);
  const [pinningKey, setPinningKey] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadServers = useCallback(
    async (discover: boolean) => {
      if (!activeBot) {
        setServers([]);
        return;
      }
      if (discover) {
        setDiscovering(true);
      } else {
        setLoading(true);
      }
      setError(null);
      try {
        const res = await onGetBotMcp(activeBot.id, discover);
        setServers(res.servers ?? []);
      } catch (err) {
        setError(
          err instanceof Error ? err.message : "Failed to load MCP servers",
        );
      } finally {
        setLoading(false);
        setDiscovering(false);
      }
    },
    [activeBot, onGetBotMcp],
  );

  useEffect(() => {
    setNotice(null);
    void loadServers(false);
  }, [loadServers]);

  const handlePinTool = async (
    serverName: string,
    tool: McpDiscoveredTool,
  ) => {
    if (!activeBot) return;
    const key = `${serverName}:${tool.name}`;
    setPinningKey(key);
    setError(null);
    setNotice(null);
    try {
      const res = await onPinBotMcpTool(
        activeBot.id,
        serverName,
        tool.name,
        tool.schema_hash,
      );
      setNotice(
        `Pinned ${res.server}/${res.tool_name} (${shortHash(res.schema_hash)})`,
      );
      await loadServers(true);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to pin MCP tool schema",
      );
    } finally {
      setPinningKey(null);
    }
  };

  return (
    <div className="inline-drawer" role="region" aria-label="MCP client gateway">
      <div className="inline-drawer-inner">
        <div className="inline-drawer-header">
          <div className="drawer-title-group">
            <Plug size={14} strokeWidth={1.6} aria-hidden="true" />
            <span className="drawer-title">
              MCP Client Gateway
              {activeBot ? ` · ${activeBot.name}` : ""}
            </span>
          </div>
          <div className="mcp-header-actions">
            {activeBot && (
              <button
                type="button"
                className="btn-xs btn-ghost-subtle"
                onClick={() => void loadServers(true)}
                disabled={loading || discovering}
                title="Run initialize + tools/list on configured MCP servers and verify SHA-256 schema hashes"
              >
                <RefreshCw
                  size={12}
                  strokeWidth={1.6}
                  className={discovering ? "spin" : ""}
                  aria-hidden="true"
                />
                <span>{discovering ? "Discovering…" : "Discover tools"}</span>
              </button>
            )}
            <button
              type="button"
              className="icon-btn-subtle"
              onClick={onClose}
              aria-label="Close MCP drawer"
            >
              <X size={14} strokeWidth={1.6} />
            </button>
          </div>
        </div>

        {error && (
          <div className="drawer-alert-error" role="alert">
            <AlertTriangle size={13} strokeWidth={1.6} aria-hidden="true" />
            <span>{error}</span>
          </div>
        )}

        {notice && (
          <div className="drawer-success-banner" role="status">
            <Check size={13} strokeWidth={1.8} aria-hidden="true" />
            <span>{notice}</span>
          </div>
        )}

        {!activeBot ? (
          <div className="mcp-empty-state">
            <p className="mcp-empty-title">No agent selected</p>
            <p className="mcp-empty-sub">
              Select an agent from the left roster to inspect its governed MCP
              servers and pinned tool schemas.
            </p>
          </div>
        ) : loading ? (
          <div className="mcp-empty-state">
            <p className="mcp-empty-sub">Loading MCP configuration…</p>
          </div>
        ) : servers.length === 0 ? (
          <div className="mcp-empty-state">
            <p className="mcp-empty-title">No MCP servers configured</p>
            <p className="mcp-empty-sub">
              Add a <code className="mono">[[mcp_servers]]</code> entry to{" "}
              <code className="mono">bots/{activeBot.id}/bot.toml</code> to
              connect stdio or HTTP MCP servers through Nirmata&apos;s sandbox,
              egress proxy, and SHA-256 schema pin gate.
            </p>
          </div>
        ) : (
          <div className="mcp-server-list">
            {servers.map((srv) => {
              const pinnedEntries = Object.entries(srv.pinned_tool_hashes);
              return (
                <div key={srv.name} className="mcp-server-card">
                  <div className="mcp-server-header">
                    <div className="mcp-server-title-row">
                      <span className="mcp-server-name mono">{srv.name}</span>
                      <span className="mcp-transport-pill mono">
                        {srv.transport}
                      </span>
                      <span className="mcp-pin-count tabular-nums">
                        {pinnedEntries.length} pinned
                      </span>
                    </div>
                    <span className="mcp-server-endpoint mono">
                      {srv.transport === "http"
                        ? srv.url || "—"
                        : srv.command || "—"}
                    </span>
                  </div>

                  {srv.discover_error && (
                    <div className="mcp-discover-error">
                      <AlertTriangle
                        size={12}
                        strokeWidth={1.6}
                        aria-hidden="true"
                      />
                      <span className="mono">{srv.discover_error}</span>
                    </div>
                  )}

                  {srv.discovered_tools.length > 0 ? (
                    <div className="mcp-tool-list">
                      {srv.discovered_tools.map((tool) => {
                        const pinKey = `${srv.name}:${tool.name}`;
                        const isPinning = pinningKey === pinKey;
                        return (
                          <div key={tool.name} className="mcp-tool-row">
                            <div className="mcp-tool-main">
                              <div className="mcp-tool-name-row">
                                <span className="mcp-tool-name mono">
                                  {tool.name}
                                </span>
                                {tool.pin_status === "pinned" && (
                                  <span className="mcp-status-pill mcp-status-pinned">
                                    <ShieldCheck
                                      size={11}
                                      strokeWidth={1.7}
                                      aria-hidden="true"
                                    />
                                    <span>Pinned</span>
                                  </span>
                                )}
                                {tool.pin_status === "unpinned" && (
                                  <span className="mcp-status-pill mcp-status-unpinned">
                                    <Lock
                                      size={11}
                                      strokeWidth={1.7}
                                      aria-hidden="true"
                                    />
                                    <span>Unpinned</span>
                                  </span>
                                )}
                                {tool.pin_status === "mismatch" && (
                                  <span
                                    className="mcp-status-pill mcp-status-mismatch"
                                    title={
                                      tool.expected_hash
                                        ? `Expected SHA-256: ${tool.expected_hash}`
                                        : "Pinned schema hash mismatch"
                                    }
                                  >
                                    <ShieldAlert
                                      size={11}
                                      strokeWidth={1.7}
                                      aria-hidden="true"
                                    />
                                    <span>Mismatch</span>
                                  </span>
                                )}
                              </div>
                              {tool.description && (
                                <p className="mcp-tool-desc">
                                  {tool.description}
                                </p>
                              )}
                              <div className="mcp-tool-hash-row mono">
                                <span title={tool.schema_hash}>
                                  sha256:{shortHash(tool.schema_hash)}
                                </span>
                                {tool.pin_status === "mismatch" &&
                                  tool.expected_hash && (
                                    <span
                                      className="mcp-expected-hash"
                                      title={tool.expected_hash}
                                    >
                                      (expected {shortHash(tool.expected_hash)})
                                    </span>
                                  )}
                              </div>
                            </div>
                            {tool.pin_status !== "pinned" && (
                              <button
                                type="button"
                                className="btn-xs btn-primary"
                                disabled={isPinning}
                                onClick={() => void handlePinTool(srv.name, tool)}
                              >
                                {isPinning
                                  ? "Pinning…"
                                  : tool.pin_status === "mismatch"
                                    ? "Re-pin schema"
                                    : "Pin schema"}
                              </button>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  ) : pinnedEntries.length > 0 ? (
                    <div className="mcp-tool-list">
                      {pinnedEntries.map(([toolName, hash]) => (
                        <div key={toolName} className="mcp-tool-row">
                          <div className="mcp-tool-main">
                            <div className="mcp-tool-name-row">
                              <span className="mcp-tool-name mono">
                                {toolName}
                              </span>
                              <span className="mcp-status-pill mcp-status-pinned">
                                <ShieldCheck
                                  size={11}
                                  strokeWidth={1.7}
                                  aria-hidden="true"
                                />
                                <span>Pinned</span>
                              </span>
                            </div>
                            <div
                              className="mcp-tool-hash-row mono"
                              title={hash}
                            >
                              sha256:{shortHash(hash)}
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="mcp-empty-sub">
                      No pinned tools yet. Click <strong>Discover tools</strong>{" "}
                      to inspect and pin schemas before execution.
                    </p>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
