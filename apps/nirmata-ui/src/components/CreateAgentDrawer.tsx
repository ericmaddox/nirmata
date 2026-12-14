import { useState } from "react";
import { AlertTriangle, Loader2, Wand2, X } from "lucide-react";
import type {
  BotRole,
  BotSummary,
  CreateBotRequest,
  PermissionProfile,
} from "../types";

const AVAILABLE_TOOLS = [
  "file_read",
  "file_write",
  "file_edit",
  "search_files",
  "argv_exec",
  "web_fetch",
  "web_search",
  "browser_control",
  "handoff",
  "tool_search",
  "shell",
  "python",
] as const;

const DEFAULT_ENABLED_TOOLS: string[] = [
  "file_read",
  "search_files",
  "web_search",
  "web_fetch",
  "browser_control",
];

const LEAD_EXCLUDED_DEFAULT_TOOLS = new Set(["shell", "python", "file_write"]);

interface CreateAgentDrawerProps {
  hasLoom: boolean;
  onCreateBot: (req: CreateBotRequest) => Promise<BotSummary>;
  onDraftWithLoom: () => void;
  onClose: () => void;
}

export function CreateAgentDrawer({
  hasLoom,
  onCreateBot,
  onDraftWithLoom,
  onClose,
}: CreateAgentDrawerProps) {
  const [botId, setBotId] = useState("");
  const [name, setName] = useState("");
  const [role, setRole] = useState<BotRole>("worker");
  const [profile, setProfile] = useState<PermissionProfile>("workspace_writer");
  const [description, setDescription] = useState("");
  const [model, setModel] = useState("qwen3-coder:30b");
  const [windowsOverride, setWindowsOverride] = useState("qwen2.5-coder:3b");
  const [enabledTools, setEnabledTools] = useState<string[]>(
    DEFAULT_ENABLED_TOOLS,
  );
  const [networkHosts, setNetworkHosts] = useState("");
  const [allowPublicWeb, setAllowPublicWeb] = useState(true);
  const [soulMarkdown, setSoulMarkdown] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const toggleTool = (tool: string) => {
    setEnabledTools((prev) =>
      prev.includes(tool) ? prev.filter((t) => t !== tool) : [...prev, tool],
    );
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting) return;
    setError(null);
    setSubmitting(true);

    const parsedHosts = networkHosts
      .split(",")
      .map((h) => h.trim())
      .filter((h) => h.length > 0);

    const req: CreateBotRequest = {
      id: botId.trim(),
      name: name.trim(),
      role,
      description: description.trim(),
      model: model.trim(),
      windows_override: windowsOverride.trim() ? windowsOverride.trim() : null,
      profile,
      tools_enabled: enabledTools,
      network_allowlist: parsedHosts,
      allow_public_web: allowPublicWeb,
      soul_markdown: soulMarkdown,
    };

    try {
      await onCreateBot(req);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  const canSubmit =
    !submitting &&
    botId.trim().length > 0 &&
    name.trim().length > 0 &&
    model.trim().length > 0 &&
    soulMarkdown.trim().length > 0;

  return (
    <form
      className="inline-drawer inline-drawer-scrollable"
      onSubmit={(e) => void handleSubmit(e)}
      aria-label="Create new agent"
    >
      <div className="inline-drawer-inner">
        <div className="inline-drawer-header">
          <span className="drawer-title">Create new agent</span>
          <button
            type="button"
            className="icon-btn-subtle"
            onClick={onClose}
            aria-label="Close create agent drawer"
            disabled={submitting}
          >
            <X size={14} strokeWidth={1.6} />
          </button>
        </div>

        <div className="drawer-shortcut-bar">
          <span className="drawer-shortcut-text">
            Want help designing this agent?
          </span>
          <button
            type="button"
            className="btn-xs btn-ghost"
            onClick={onDraftWithLoom}
            disabled={submitting}
            title={
              hasLoom
                ? "Switch to Loom and pre-fill a bot architecture prompt"
                : "Pre-fill a bot architecture prompt in the composer"
            }
          >
            <Wand2 size={12} strokeWidth={1.6} aria-hidden="true" />
            <span>Draft with Loom</span>
          </button>
        </div>

        {error && (
          <div className="drawer-error-banner" role="alert">
            <AlertTriangle size={14} strokeWidth={1.6} aria-hidden="true" />
            <span className="mono">{error}</span>
          </div>
        )}

        <div className="drawer-grid-2">
          <label className="drawer-field" htmlFor="create-bot-id">
            <span className="drawer-label">Agent ID</span>
            <input
              id="create-bot-id"
              name="id"
              type="text"
              className="drawer-input mono"
              value={botId}
              onChange={(e) => setBotId(e.target.value)}
              placeholder="e.g. qa-reviewer"
              disabled={submitting}
              autoComplete="off"
              spellCheck={false}
            />
          </label>
          <label className="drawer-field" htmlFor="create-bot-name">
            <span className="drawer-label">Display name</span>
            <input
              id="create-bot-name"
              name="name"
              type="text"
              className="drawer-input"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. QA Reviewer"
              disabled={submitting}
              autoComplete="off"
            />
          </label>
        </div>

        <div className="drawer-grid-2">
          <label className="drawer-field" htmlFor="create-bot-role">
            <span className="drawer-label">Role</span>
            <select
              id="create-bot-role"
              name="role"
              className="drawer-select mono"
              value={role}
              onChange={(e) => {
                const nextRole = e.target.value as BotRole;
                setRole(nextRole);
                if (nextRole === "lead") {
                  setEnabledTools((prev) =>
                    prev.filter((t) => !LEAD_EXCLUDED_DEFAULT_TOOLS.has(t)),
                  );
                }
              }}
              disabled={submitting}
            >
              <option value="worker">worker</option>
              <option value="lead">lead</option>
            </select>
          </label>
          <label className="drawer-field" htmlFor="create-bot-profile">
            <span className="drawer-label">Permission profile</span>
            <select
              id="create-bot-profile"
              name="profile"
              className="drawer-select mono"
              value={profile}
              onChange={(e) =>
                setProfile(e.target.value as PermissionProfile)
              }
              disabled={submitting}
            >
              <option value="read_only">read_only</option>
              <option value="workspace_writer">workspace_writer</option>
              <option value="lead_coordinator">lead_coordinator</option>
            </select>
          </label>
        </div>

        <label className="drawer-field" htmlFor="create-bot-desc">
          <span className="drawer-label">Description</span>
          <input
            id="create-bot-desc"
            name="description"
            type="text"
            className="drawer-input"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Short summary of this agent's responsibility"
            disabled={submitting}
          />
        </label>

        <div className="drawer-grid-2">
          <label className="drawer-field" htmlFor="create-bot-model">
            <span className="drawer-label">Model</span>
            <input
              id="create-bot-model"
              name="model"
              type="text"
              className="drawer-input mono"
              value={model}
              onChange={(e) => setModel(e.target.value)}
              disabled={submitting}
              spellCheck={false}
            />
          </label>
          <label className="drawer-field" htmlFor="create-bot-win-model">
            <span className="drawer-label">Windows override</span>
            <input
              id="create-bot-win-model"
              name="windows_override"
              type="text"
              className="drawer-input mono"
              value={windowsOverride}
              onChange={(e) => setWindowsOverride(e.target.value)}
              disabled={submitting}
              spellCheck={false}
            />
          </label>
        </div>

        <div className="drawer-field">
          <span className="drawer-label">Enabled tools</span>
          <div className="tool-checkbox-grid">
            {AVAILABLE_TOOLS.map((tool) => {
              const checked = enabledTools.includes(tool);
              const inputId = `create-bot-tool-${tool}`;
              return (
                <label
                  key={tool}
                  htmlFor={inputId}
                  className={`tool-checkbox-item ${
                    checked ? "tool-checkbox-checked" : ""
                  }`}
                >
                  <input
                    id={inputId}
                    name="tools_enabled"
                    type="checkbox"
                    value={tool}
                    checked={checked}
                    onChange={() => toggleTool(tool)}
                    disabled={submitting}
                  />
                  <span className="mono">{tool}</span>
                </label>
              );
            })}
          </div>
        </div>

        <label className="drawer-field" htmlFor="create-bot-hosts">
          <span className="drawer-label">Network allowlist</span>
          <input
            id="create-bot-hosts"
            name="network_allowlist"
            type="text"
            className="drawer-input mono"
            value={networkHosts}
            onChange={(e) => setNetworkHosts(e.target.value)}
            placeholder="api.github.com, docs.rs"
            disabled={submitting}
            spellCheck={false}
          />
          <span className="drawer-field-helper">
            Named hosts only — wildcards like * are rejected
          </span>
        </label>

        <label
          className={`drawer-checkbox-row ${
            allowPublicWeb ? "drawer-checkbox-checked" : ""
          }`}
          htmlFor="create-bot-public-web"
        >
          <input
            id="create-bot-public-web"
            name="allow_public_web"
            type="checkbox"
            checked={allowPublicWeb}
            onChange={(e) => setAllowPublicWeb(e.target.checked)}
            disabled={submitting}
          />
          <span className="drawer-checkbox-text">
            Allow outbound public internet access (anti-SSRF blocks
            local/private IPs; zero inbound exposure)
          </span>
        </label>

        <label className="drawer-field" htmlFor="create-bot-soul">
          <span className="drawer-label">SOUL.md instructions *</span>
          <textarea
            id="create-bot-soul"
            name="soul_markdown"
            required
            className="drawer-textarea mono"
            rows={4}
            value={soulMarkdown}
            onChange={(e) => setSoulMarkdown(e.target.value)}
            placeholder={"# Role\nYou are a focused specialist working strictly inside your workspace."}
            disabled={submitting}
          />
        </label>

        <div className="inline-drawer-footer inline-drawer-footer-actions">
          <button
            type="button"
            className="btn-sm btn-ghost"
            onClick={onClose}
            disabled={submitting}
          >
            Cancel
          </button>
          <button
            type="submit"
            className="btn-sm btn-primary"
            disabled={!canSubmit}
          >
            {submitting && (
              <Loader2
                size={13}
                strokeWidth={1.8}
                className="spin-icon"
                aria-hidden="true"
              />
            )}
            <span>{submitting ? "Creating…" : "Create agent"}</span>
          </button>
        </div>
      </div>
    </form>
  );
}
