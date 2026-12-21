import { useCallback, useEffect, useState } from "react";
import { ShieldBan, ShieldCheck, Trash2, X } from "lucide-react";
import type { BotRulesResponse } from "../types";

interface RulesDrawerProps {
  botId: string;
  botName: string;
  onGetRules: (botId: string) => Promise<BotRulesResponse>;
  onDeleteRule: (
    botId: string,
    kind: "allow" | "block",
    rule: string,
  ) => Promise<BotRulesResponse>;
  onClose: () => void;
}

function isLegacyInertAllowRule(rule: string): boolean {
  const trimmed = rule.trim().toLowerCase();
  return !trimmed.includes(":") || trimmed.startsWith("host:");
}

export function RulesDrawer({
  botId,
  botName,
  onGetRules,
  onDeleteRule,
  onClose,
}: RulesDrawerProps) {
  const [rules, setRules] = useState<BotRulesResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [deletingKey, setDeletingKey] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await onGetRules(botId);
      setRules(data);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to load approval rules.",
      );
    } finally {
      setLoading(false);
    }
  }, [botId, onGetRules]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleDelete = async (kind: "allow" | "block", rule: string) => {
    const key = `${kind}:${rule}`;
    setDeletingKey(key);
    setError(null);
    try {
      const updated = await onDeleteRule(botId, kind, rule);
      setRules(updated);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete rule.");
    } finally {
      setDeletingKey(null);
    }
  };

  const allowRules = rules?.allow_rules ?? [];
  const blockRules = rules?.block_rules ?? [];

  return (
    <section
      className="inline-drawer"
      aria-label={`Approval rules for ${botName}`}
    >
      <div className="inline-drawer-inner">
        <div className="inline-drawer-header">
          <span className="drawer-title">Approval rules · {botName}</span>
          <button
            type="button"
            className="icon-btn-subtle"
            onClick={onClose}
            aria-label="Close rules drawer"
          >
            <X size={14} strokeWidth={1.6} />
          </button>
        </div>

        <p className="inline-drawer-hint">
          Precedence: <strong>Block</strong> overrides <strong>Allow</strong>,{" "}
          <strong>Turbo</strong>, and <strong>Auto</strong>. Allow rules are
          scoped to the exact approved command, path, or host. Tainted or
          JSON-repaired calls always prompt.
        </p>

        {error && (
          <div className="rules-drawer-error" role="alert">
            {error}
          </div>
        )}

        {loading ? (
          <div className="rules-drawer-empty">Loading rules…</div>
        ) : allowRules.length === 0 && blockRules.length === 0 ? (
          <div className="rules-drawer-empty">
            No saved allow or block rules for {botName}. Use &quot;Always
            allow&quot; or &quot;Always block&quot; on an approval prompt to add
            one.
          </div>
        ) : (
          <div className="rules-drawer-columns">
            <div className="rules-list-group">
              <div className="rules-group-label">
                <ShieldBan size={12} strokeWidth={1.7} aria-hidden="true" />
                <span>Block rules ({blockRules.length})</span>
              </div>
              {blockRules.length === 0 ? (
                <div className="rules-drawer-empty-sub">None</div>
              ) : (
                <ul className="rules-list">
                  {blockRules.map((rule) => {
                    const key = `block:${rule}`;
                    return (
                      <li key={key} className="rules-list-item">
                        <span className="rules-rule-text mono" title={rule}>
                          {rule}
                        </span>
                        <button
                          type="button"
                          className="icon-btn-subtle rules-delete-btn"
                          disabled={deletingKey === key}
                          onClick={() => void handleDelete("block", rule)}
                          aria-label={`Delete block rule ${rule}`}
                          title="Delete block rule"
                        >
                          <Trash2 size={12} strokeWidth={1.7} />
                        </button>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>

            <div className="rules-list-group">
              <div className="rules-group-label">
                <ShieldCheck size={12} strokeWidth={1.7} aria-hidden="true" />
                <span>Scoped allow rules ({allowRules.length})</span>
              </div>
              {allowRules.length === 0 ? (
                <div className="rules-drawer-empty-sub">None</div>
              ) : (
                <ul className="rules-list">
                  {allowRules.map((rule) => {
                    const key = `allow:${rule}`;
                    const legacyInert = isLegacyInertAllowRule(rule);
                    return (
                      <li key={key} className="rules-list-item">
                        <span className="rules-rule-main">
                          <span className="rules-rule-text mono" title={rule}>
                            {rule}
                          </span>
                          {legacyInert && (
                            <span
                              className="rules-legacy-badge"
                              title="Pre-v1.2 broad allow rule — inert (does not auto-approve). Safe to delete."
                            >
                              Legacy · inert
                            </span>
                          )}
                        </span>
                        <button
                          type="button"
                          className="icon-btn-subtle rules-delete-btn"
                          disabled={deletingKey === key}
                          onClick={() => void handleDelete("allow", rule)}
                          aria-label={`Delete allow rule ${rule}`}
                          title="Delete allow rule"
                        >
                          <Trash2 size={12} strokeWidth={1.7} />
                        </button>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
