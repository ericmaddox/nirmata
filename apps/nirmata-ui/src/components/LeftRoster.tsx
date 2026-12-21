import { Loader2, OctagonX, Plus, RotateCcw, ShieldAlert, Users } from "lucide-react";
import type { BotSummary, WorkbenchState } from "../types";
import { BotAvatar } from "./BotAvatar";

interface LeftRosterProps {
  bots: BotSummary[];
  selectedBotId: string | null;
  teamRoomOpen: boolean;
  onSelectTeamRoom: () => void;
  workbench: WorkbenchState | null;
  createDrawerOpen: boolean;
  daemonUrl?: string;
  onSelectBot: (botId: string) => void;
  onEditBotAvatar?: (bot: BotSummary) => void;
  onToggleCreateDrawer: () => void;
  onKillBot: (botId: string) => void;
  onReviveBot: (botId: string) => void;
  onToggleSkill: (botId: string, skill: string, nextEnabled: boolean) => void;
  togglingSkillKey: string | null;
  killingBotId: string | null;
  resettingBotId: string | null;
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
  teamRoomOpen,
  onSelectTeamRoom,
  workbench,
  createDrawerOpen,
  daemonUrl,
  onSelectBot,
  onEditBotAvatar,
  onToggleCreateDrawer,
  onKillBot,
  onReviveBot,
  onToggleSkill,
  togglingSkillKey,
  killingBotId,
  resettingBotId,
}: LeftRosterProps) {
  const selectedBot = bots.find((b) => b.id === selectedBotId) ?? null;
  const skillEntries = selectedBot
    ? Object.entries(selectedBot.skills).sort(([a], [b]) => a.localeCompare(b))
    : [];
  const isProgressiveSkills = Boolean(workbench?.progressive_skills);
  const skillsLoaded = workbench?.skills_loaded ?? [];
  const skillsLoadedSet = new Set(skillsLoaded);
  const hasDisclosureStats =
    selectedBot !== null &&
    (isProgressiveSkills || workbench?.skills_available !== undefined);
  const skillsAvailable = workbench?.skills_available ?? skillEntries.length;

  return (
    <aside className="col-left">
      <div className="sidebar-section roster-section">
        <div className="section-header">
          <div className="section-header-title">
            <span className="section-label">Agents</span>
            <span className="section-count tabular">{bots.length}</span>
          </div>
          <button
            type="button"
            className={`section-action-btn ${
              createDrawerOpen ? "section-action-btn-active" : ""
            }`}
            onClick={onToggleCreateDrawer}
            title="Create new agent (POST /api/bots)"
          >
            <Plus size={12} strokeWidth={1.6} aria-hidden="true" />
            <span>New</span>
          </button>
        </div>

        <div className="roster-list">
          <div
            className={`bot-item ${teamRoomOpen ? "bot-item-selected" : ""}`}
          >
            <button
              type="button"
              className="bot-select-btn"
              onClick={onSelectTeamRoom}
              aria-current={teamRoomOpen ? "true" : undefined}
            >
              <div className="bot-monogram" aria-hidden="true">
                <Users size={13} strokeWidth={1.7} aria-hidden="true" />
              </div>
              <div className="bot-meta">
                <div className="bot-name-row">
                  <span className="bot-name">Team Room</span>
                  <span className="bot-lead-tag mono">@</span>
                </div>
                <span className="bot-desc">
                  Direct @mention routing across all bots.
                </span>
              </div>
            </button>
          </div>
          {bots.length === 0 ? (
            <div className="sidebar-empty">
              No agents loaded. Start{" "}
              <span className="mono">nirmata-daemon</span> to connect.
            </div>
          ) : (
            bots.map((bot) => {
              const isSelected = !teamRoomOpen && bot.id === selectedBotId;
              const isKilled = bot.status === "killed";
              const isBusy =
                killingBotId === bot.id || resettingBotId === bot.id;
              const isTainted = bot.taint_state?.status === "tainted";
              const latestTaintSource =
                bot.taint_state?.status === "tainted" &&
                bot.taint_state.sources.length > 0
                  ? bot.taint_state.sources[bot.taint_state.sources.length - 1]
                  : null;
              const taintTitle = latestTaintSource
                ? `External taint active (${bot.taint_state.status === "tainted" ? bot.taint_state.sources.length : 0}) · ${latestTaintSource.tool}: ${latestTaintSource.summary}`
                : "External taint active";

              return (
                <div
                  key={bot.id}
                  className={`bot-item ${isSelected ? "bot-item-selected" : ""} ${
                    isKilled ? "bot-item-killed" : ""
                  }`}
                >
                  <div
                    className="bot-item-avatar"
                    onClick={() => onSelectBot(bot.id)}
                  >
                    <BotAvatar
                      botId={bot.id}
                      botName={bot.name}
                      avatarVersion={bot.avatar_version}
                      avatarRecipe={bot.avatar_recipe}
                      daemonUrl={daemonUrl}
                      size={30}
                      onEdit={
                        onEditBotAvatar ? () => onEditBotAvatar(bot) : undefined
                      }
                    />
                  </div>
                  <button
                    type="button"
                    className="bot-select-btn"
                    onClick={() => onSelectBot(bot.id)}
                    aria-current={isSelected ? "true" : undefined}
                  >
                    <div className="bot-meta">
                      <div className="bot-name-row">
                        <span className="bot-name">{bot.name}</span>
                        {bot.role === "lead" && (
                          <span className="bot-lead-tag mono">Lead</span>
                        )}
                        <span className="bot-status-indicators">
                          {isTainted && (
                            <span
                              className="bot-taint-icon"
                              title={taintTitle}
                              aria-label="External taint active"
                            >
                              <ShieldAlert
                                size={12}
                                strokeWidth={1.7}
                                aria-hidden="true"
                              />
                            </span>
                          )}
                          <span
                            className={`status-dot status-${bot.status}`}
                            title={`${formatStatusLabel(bot.status)} · ${bot.daily_actions}/${bot.daily_action_cap} actions`}
                          />
                        </span>
                      </div>
                      <div className="bot-desc" title={bot.description}>
                        {bot.description || bot.id}
                      </div>
                    </div>
                  </button>

                  {isKilled ? (
                    <button
                      type="button"
                      className="bot-action-btn bot-action-revive"
                      disabled={isBusy}
                      title={`Revive ${bot.name} (POST /api/bots/${bot.id}/reset)`}
                      aria-label={`Revive ${bot.name}`}
                      onClick={() => onReviveBot(bot.id)}
                    >
                      {resettingBotId === bot.id ? (
                        <Loader2
                          size={13}
                          strokeWidth={1.6}
                          className="spin-icon"
                        />
                      ) : (
                        <RotateCcw size={13} strokeWidth={1.6} />
                      )}
                    </button>
                  ) : (
                    <button
                      type="button"
                      className="bot-action-btn bot-action-kill"
                      disabled={isBusy}
                      title={`Stop ${bot.name}`}
                      aria-label={`Stop ${bot.name}`}
                      onClick={() => onKillBot(bot.id)}
                    >
                      {killingBotId === bot.id ? (
                        <Loader2
                          size={13}
                          strokeWidth={1.6}
                          className="spin-icon"
                        />
                      ) : (
                        <OctagonX size={13} strokeWidth={1.6} />
                      )}
                    </button>
                  )}
                </div>
              );
            })
          )}
        </div>
      </div>

      <div className="sidebar-divider" />

      <div className="sidebar-section skills-section">
        <div className="section-header">
          <div className="section-header-title">
            <span className="section-label">Skills</span>
            {selectedBot && isProgressiveSkills && (
              <span
                className="skills-progressive-badge"
                title="Progressive disclosure active — full skill instructions load on demand via load_skill"
              >
                Progressive
              </span>
            )}
          </div>
          {hasDisclosureStats ? (
            <span
              className="section-count tabular"
              title={`${skillsLoaded.length} of ${skillsAvailable} available skills loaded into context`}
            >
              {skillsLoaded.length} / {skillsAvailable} loaded
            </span>
          ) : (
            <span className="section-count tabular">{skillEntries.length}</span>
          )}
        </div>

        <div className="skills-list">
          {!selectedBot ? (
            <div className="sidebar-empty">Select an agent to configure skills.</div>
          ) : skillEntries.length === 0 ? (
            <div className="sidebar-empty">
              No skills configured for {selectedBot.name}.
            </div>
          ) : (
            skillEntries.map(([skillName, enabled]) => {
              const toggleKey = `${selectedBot.id}:${skillName}`;
              const busy = togglingSkillKey === toggleKey;
              const isLoaded = skillsLoadedSet.has(skillName);
              return (
                <label
                  key={skillName}
                  className={`skill-row ${busy ? "skill-row-busy" : ""}`}
                >
                  <span className="skill-name-group">
                    <span className="skill-name mono" title={skillName}>
                      {skillName}
                    </span>
                    {isLoaded && (
                      <span
                        className="skill-loaded-pill"
                        title="Loaded into session context via load_skill"
                      >
                        Loaded
                      </span>
                    )}
                  </span>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={enabled}
                    disabled={busy || selectedBot.status === "killed"}
                    className={`skill-switch ${enabled ? "skill-switch-on" : ""}`}
                    onClick={() =>
                      onToggleSkill(selectedBot.id, skillName, !enabled)
                    }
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
