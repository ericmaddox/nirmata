import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  Loader2,
  RotateCcw,
  Trash2,
  X,
} from "lucide-react";
import type {
  BotSchedule,
  CreateScheduleRequest,
  DeleteScheduleResponse,
} from "../types";

interface SchedulesDrawerProps {
  botId: string;
  botName: string;
  onListSchedules: (botId: string) => Promise<BotSchedule[]>;
  onCreateSchedule: (req: CreateScheduleRequest) => Promise<BotSchedule>;
  onToggleSchedule: (id: string, enabled?: boolean) => Promise<BotSchedule>;
  onResetSchedule: (id: string) => Promise<BotSchedule>;
  onDeleteSchedule: (id: string) => Promise<DeleteScheduleResponse>;
  onClose: () => void;
}

export function SchedulesDrawer({
  botId,
  botName,
  onListSchedules,
  onCreateSchedule,
  onToggleSchedule,
  onResetSchedule,
  onDeleteSchedule,
  onClose,
}: SchedulesDrawerProps) {
  const [schedules, setSchedules] = useState<BotSchedule[]>([]);
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [prompt, setPrompt] = useState("");
  const [intervalSecs, setIntervalSecs] = useState("3600");
  const [cronExpr, setCronExpr] = useState("");
  const [maxFailures, setMaxFailures] = useState("3");

  const loadSchedules = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const list = await onListSchedules(botId);
      setSchedules(list);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [botId, onListSchedules]);

  useEffect(() => {
    void loadSchedules();
  }, [loadSchedules]);

  const handleToggle = async (schedule: BotSchedule) => {
    setBusyId(schedule.id);
    setError(null);
    try {
      const updated = await onToggleSchedule(schedule.id, !schedule.enabled);
      setSchedules((prev) =>
        prev.map((s) => (s.id === updated.id ? updated : s)),
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  };

  const handleReset = async (schedule: BotSchedule) => {
    setBusyId(schedule.id);
    setError(null);
    try {
      const updated = await onResetSchedule(schedule.id);
      setSchedules((prev) =>
        prev.map((s) => (s.id === updated.id ? updated : s)),
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  };

  const handleDelete = async (schedule: BotSchedule) => {
    setBusyId(schedule.id);
    setError(null);
    try {
      await onDeleteSchedule(schedule.id);
      setSchedules((prev) => prev.filter((s) => s.id !== schedule.id));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  };

  const handleAddSchedule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (adding) return;

    const trimmedPrompt = prompt.trim();
    const parsedInterval = Number.parseInt(intervalSecs, 10);
    const parsedMaxFailures = Number.parseInt(maxFailures, 10);

    if (!trimmedPrompt) return;

    setAdding(true);
    setError(null);
    try {
      const created = await onCreateSchedule({
        bot_id: botId,
        prompt: trimmedPrompt,
        interval_secs: Number.isFinite(parsedInterval) ? parsedInterval : 0,
        cron_expr: cronExpr.trim() ? cronExpr.trim() : null,
        enabled: true,
        max_consecutive_failures: Number.isFinite(parsedMaxFailures)
          ? parsedMaxFailures
          : 3,
      });
      setSchedules((prev) => [...prev, created]);
      setPrompt("");
      setCronExpr("");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setAdding(false);
    }
  };

  return (
    <section
      className="inline-drawer inline-drawer-scrollable"
      aria-label={`Schedules for ${botName}`}
    >
      <div className="inline-drawer-inner">
        <div className="inline-drawer-header">
          <div className="drawer-title-group">
            <span className="drawer-title">Schedules</span>
            <span className="section-count tabular">{schedules.length}</span>
          </div>
          <button
            type="button"
            className="icon-btn-subtle"
            onClick={onClose}
            aria-label="Close schedules drawer"
          >
            <X size={14} strokeWidth={1.6} />
          </button>
        </div>

        {error && (
          <div className="drawer-error-banner" role="alert">
            <AlertTriangle size={14} strokeWidth={1.6} aria-hidden="true" />
            <span className="mono">{error}</span>
          </div>
        )}

        <div className="schedules-list">
          {loading ? (
            <div className="schedules-empty">
              <Loader2
                size={13}
                strokeWidth={1.6}
                className="spin-icon"
                aria-hidden="true"
              />
              <span>Loading schedules…</span>
            </div>
          ) : schedules.length === 0 ? (
            <div className="schedules-empty">
              No recurring schedules configured for {botName}.
            </div>
          ) : (
            schedules.map((sched) => {
              const isBusy = busyId === sched.id;
              return (
                <div
                  key={sched.id}
                  className={`schedule-row ${
                    !sched.enabled ? "schedule-row-disabled" : ""
                  }`}
                >
                  <div className="schedule-row-main">
                    <div className="schedule-prompt">{sched.prompt}</div>
                    <div className="schedule-meta tabular">
                      <span className="mono">Every {sched.interval_secs}s</span>
                      {sched.cron_expr && (
                        <>
                          <span className="chat-header-sep" aria-hidden="true">
                            ·
                          </span>
                          <span className="mono">{sched.cron_expr}</span>
                        </>
                      )}
                      <span className="chat-header-sep" aria-hidden="true">
                        ·
                      </span>
                      <span className="mono">
                        {sched.consecutive_failures}/
                        {sched.max_consecutive_failures} failures
                      </span>
                      {sched.auto_paused && (
                        <>
                          <span className="chat-header-sep" aria-hidden="true">
                            ·
                          </span>
                          <span className="schedule-autopause">
                            <span
                              className="status-dot status-paused"
                              aria-hidden="true"
                            />
                            <span>Auto-paused</span>
                          </span>
                        </>
                      )}
                    </div>
                  </div>

                  <div className="schedule-row-actions">
                    <button
                      type="button"
                      role="switch"
                      aria-checked={sched.enabled}
                      aria-label={`Toggle schedule ${sched.prompt}`}
                      disabled={isBusy}
                      className={`skill-switch ${
                        sched.enabled ? "skill-switch-on" : ""
                      }`}
                      onClick={() => void handleToggle(sched)}
                      title={sched.enabled ? "Disable schedule" : "Enable schedule"}
                    >
                      <span className="skill-switch-thumb" />
                    </button>

                    {sched.auto_paused && (
                      <button
                        type="button"
                        className="icon-btn-subtle schedule-action-reset"
                        disabled={isBusy}
                        onClick={() => void handleReset(sched)}
                        aria-label="Reset auto-pause"
                        title="Reset auto-pause circuit breaker (POST /api/schedules/{id}/reset)"
                      >
                        <RotateCcw size={13} strokeWidth={1.6} />
                      </button>
                    )}

                    <button
                      type="button"
                      className="icon-btn-subtle schedule-action-delete"
                      disabled={isBusy}
                      onClick={() => void handleDelete(sched)}
                      aria-label="Delete schedule"
                      title="Delete schedule (DELETE /api/schedules/{id})"
                    >
                      <Trash2 size={13} strokeWidth={1.6} />
                    </button>
                  </div>
                </div>
              );
            })
          )}
        </div>

        <form
          className="schedules-add-form"
          onSubmit={(e) => void handleAddSchedule(e)}
        >
          <label className="drawer-field" htmlFor="sched-prompt">
            <span className="drawer-label">Prompt</span>
            <input
              id="sched-prompt"
              name="prompt"
              type="text"
              className="drawer-input"
              value={prompt}
              onChange={(e) => setPrompt(e.target.value)}
              placeholder="Summarize workspace status and verify tests…"
              disabled={adding}
            />
          </label>

          <div className="drawer-grid">
            <label className="drawer-field" htmlFor="sched-interval">
              <span className="drawer-label">Interval (sec)</span>
              <input
                id="sched-interval"
                name="interval_secs"
                type="number"
                min={1}
                className="drawer-input mono tabular"
                value={intervalSecs}
                onChange={(e) => setIntervalSecs(e.target.value)}
                disabled={adding}
              />
            </label>

            <label className="drawer-field" htmlFor="sched-cron">
              <span className="drawer-label">Cron (optional)</span>
              <input
                id="sched-cron"
                name="cron_expr"
                type="text"
                className="drawer-input mono"
                value={cronExpr}
                onChange={(e) => setCronExpr(e.target.value)}
                placeholder="0 2 * * *"
                disabled={adding}
                spellCheck={false}
              />
            </label>

            <label className="drawer-field" htmlFor="sched-max-failures">
              <span className="drawer-label">Max failures</span>
              <input
                id="sched-max-failures"
                name="max_consecutive_failures"
                type="number"
                min={1}
                className="drawer-input mono tabular"
                value={maxFailures}
                onChange={(e) => setMaxFailures(e.target.value)}
                disabled={adding}
              />
            </label>
          </div>

          <div className="inline-drawer-footer">
            <button
              type="submit"
              className="btn-sm btn-primary"
              disabled={adding || !prompt.trim()}
            >
              {adding && (
                <Loader2
                  size={13}
                  strokeWidth={1.8}
                  className="spin-icon"
                  aria-hidden="true"
                />
              )}
              <span>{adding ? "Adding…" : "Add schedule"}</span>
            </button>
          </div>
        </form>
      </div>
    </section>
  );
}
