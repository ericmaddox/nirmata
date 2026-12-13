import type { BotSummary } from "../types";

interface LeftRosterProps {
  bots: BotSummary[];
  selectedBotId: string | null;
  onSelectBot: (botId: string) => void;
  onKillBot: (botId: string) => void;
  onToggleSkill: (botId: string, skill: string, nextEnabled: boolean) => void;
  togglingSkillKey: string | null;
  killingBotId: string | null;
}

function getInitials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "??";
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
}

function formatStatusLabel(status: BotSummary["status"]): string {
  switch (status) {
    case "waiting_approval":
      return "approval";
    default:
      return status;
  }
}

export function LeftRoster({
  bots,
  selectedBotId,
  onSelectBot,
  onKillBot,
  onToggleSkill,
  togglingSkillKey,
  killingBotId,
}: LeftRosterProps) {
  const selectedBot = bots.find((b) => b.id === selectedBotId) ?? null;
  const skillEntries = selectedBot
    ? Object.entries(selectedBot.skills).sort(([a], [b]) => a.localeCompare(b))
    : [];

  return (
    <aside className="col-left">
      <div className="panel-header">
        <span className="panel-title">BOT ROSTER</span>
        <span className="panel-count mono">{bots.length}</span>
      </div>

      <div className="roster-list">
        {bots.length === 0 ? (
          <div className="empty-state">
            No bots loaded. Start <span className="mono">nirmata-daemon</span> to
            populate the roster.
          </div>
        ) : (
          bots.map((bot) => {
            const isSelected = bot.id === selectedBotId;
            const isKilled = bot.status === "killed";
            return (
              <div
                key={bot.id}
                className={`roster-item ${isSelected ? "roster-item-selected" : ""}`}
                onClick={() => onSelectBot(bot.id)}
                role="button"
                tabIndex={0}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    onSelectBot(bot.id);
                  }
                }}
              >
                <div className="bot-avatar" aria-hidden="true">
                  {getInitials(bot.name)}
                </div>

                <div className="bot-meta">
                  <div className="bot-name-row">
                    <span className="bot-name">{bot.name}</span>
                    {bot.role === "lead" && <span className="lead-badge">LEAD</span>}
                  </div>
                  <div className="bot-desc" title={bot.description}>
                    {bot.description || bot.id}
                  </div>
                  <div className="bot-status-row">
                    <span className={`status-dot status-${bot.status}`} />
                    <span className="status-text mono">
                      {formatStatusLabel(bot.status)}
                    </span>
                    <span className="bot-actions-cap mono">
                      {bot.daily_actions}/{bot.daily_action_cap}
                    </span>
                  </div>
                </div>

                <button
                  type="button"
                  className="bot-kill-btn"
                  disabled={isKilled || killingBotId === bot.id}
                  title={isKilled ? "Bot is killed" : `Kill ${bot.name}`}
                  onClick={(e) => {
                    e.stopPropagation();
                    onKillBot(bot.id);
                  }}
                >
                  {killingBotId === bot.id ? "…" : "✕"}
                </button>
              </div>
            );
          })
        )}
      </div>

      <div className="skills-section">
        <div className="panel-header">
          <span className="panel-title">SESSION SKILLS</span>
          <span className="panel-count mono">{skillEntries.length}</span>
        </div>

        <div className="skills-list">
          {!selectedBot ? (
            <div className="empty-state">Select a bot to inspect skills.</div>
          ) : skillEntries.length === 0 ? (
            <div className="empty-state">No skills configured for {selectedBot.name}.</div>
          ) : (
            skillEntries.map(([skillName, enabled]) => {
              const toggleKey = `${selectedBot.id}:${skillName}`;
              const busy = togglingSkillKey === toggleKey;
              return (
                <label
                  key={skillName}
                  className={`skill-row ${busy ? "skill-row-busy" : ""}`}
                >
                  <span className="skill-name mono">{skillName}</span>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={enabled}
                    disabled={busy || selectedBot.status === "killed"}
                    className={`skill-switch ${enabled ? "skill-switch-on" : ""}`}
                    onClick={() => onToggleSkill(selectedBot.id, skillName, !enabled)}
                  >
                    <span className="skill-switch-thumb" />
                  </button>
                </label>
              );
            })
          )}
        </div>
      </div>
    </aside>
  );
}
