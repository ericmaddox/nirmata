import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  Check,
  KeyRound,
  Loader2,
  RefreshCw,
  SlidersHorizontal,
  Trash2,
  X,
} from "lucide-react";
import { OnboardingDrawer } from "./OnboardingDrawer";
import type {
  BotSummary,
  ProviderKeyResponse,
  OnboardingModelsResponse,
  ProviderKind,
  PullModelResponse,
  ProvidersStatusResponse,
  UpdateBotModelRequest,
  UpdateBotModelResponse,
} from "../types";

const PROVIDER_LABELS: Record<ProviderKind, string> = {
  ollama: "Ollama",
  openai: "OpenAI",
  anthropic: "Anthropic",
  gemini: "Gemini",
};

const MODEL_PLACEHOLDERS: Record<ProviderKind, string> = {
  ollama: "qwen3-coder:30b",
  openai: "gpt-4o-mini",
  anthropic: "claude-3-5-sonnet-latest",
  gemini: "gemini-2.5-flash",
};

const ALL_PROVIDERS: ProviderKind[] = [
  "ollama",
  "openai",
  "anthropic",
  "gemini",
];

function formatUsd(amount: number): string {
  if (!Number.isFinite(amount) || amount <= 0) {
    return "$0.00";
  }
  if (amount < 0.01) {
    return `$${amount.toFixed(4)}`;
  }
  return `$${amount.toFixed(2)}`;
}

function formatTokens(tokens: number): string {
  if (!Number.isFinite(tokens) || tokens <= 0) {
    return "0";
  }
  return Math.round(tokens).toLocaleString("en-US");
}

interface ModelRoutingDrawerProps {
  activeBot: BotSummary | null;
  onGetOnboardingModels: () => Promise<OnboardingModelsResponse>;
  onPullModel: (model: string) => Promise<PullModelResponse>;
  onGetProvidersStatus: () => Promise<ProvidersStatusResponse>;
  onSetProviderKey: (
    provider: ProviderKind,
    apiKey: string,
  ) => Promise<ProviderKeyResponse>;
  onDeleteProviderKey: (provider: ProviderKind) => Promise<ProviderKeyResponse>;
  onUpdateBotModel: (
    botId: string,
    payload: UpdateBotModelRequest,
  ) => Promise<UpdateBotModelResponse>;
  onClose: () => void;
}

export function ModelRoutingDrawer({
  activeBot,
  onGetOnboardingModels,
  onPullModel,
  onGetProvidersStatus,
  onSetProviderKey,
  onDeleteProviderKey,
  onUpdateBotModel,
  onClose,
}: ModelRoutingDrawerProps) {
  const [status, setStatus] = useState<ProvidersStatusResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [keyDrafts, setKeyDrafts] = useState<Record<string, string>>({});
  const [busyProvider, setBusyProvider] = useState<ProviderKind | null>(null);

  // Active bot routing & budget form state
  const [provider, setProvider] = useState<ProviderKind>(
    activeBot?.provider ?? "ollama",
  );
  const [model, setModel] = useState<string>(activeBot?.model ?? "");
  const [dailyTokenCap, setDailyTokenCap] = useState<string>(
    activeBot?.budget?.daily_token_cap != null
      ? String(activeBot.budget.daily_token_cap)
      : "",
  );
  const [dailyUsdCap, setDailyUsdCap] = useState<string>(
    activeBot?.budget?.daily_usd_cap != null
      ? String(activeBot.budget.daily_usd_cap)
      : "",
  );
  const [escalationProvider, setEscalationProvider] = useState<
    ProviderKind | ""
  >(activeBot?.budget?.escalation_provider ?? "");
  const [escalationModel, setEscalationModel] = useState<string>(
    activeBot?.budget?.escalation_model ?? "",
  );
  const [savingBot, setSavingBot] = useState(false);

  const loadStatus = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await onGetProvidersStatus();
      setStatus(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [onGetProvidersStatus]);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  // Sync active bot fields whenever the selected bot or its saved routing changes.
  useEffect(() => {
    if (!activeBot) {
      setProvider("ollama");
      setModel("");
      setDailyTokenCap("");
      setDailyUsdCap("");
      setEscalationProvider("");
      setEscalationModel("");
      return;
    }
    setProvider(activeBot.provider ?? "ollama");
    setModel(activeBot.model ?? "");
    setDailyTokenCap(
      activeBot.budget?.daily_token_cap != null
        ? String(activeBot.budget.daily_token_cap)
        : "",
    );
    setDailyUsdCap(
      activeBot.budget?.daily_usd_cap != null
        ? String(activeBot.budget.daily_usd_cap)
        : "",
    );
    setEscalationProvider(activeBot.budget?.escalation_provider ?? "");
    setEscalationModel(activeBot.budget?.escalation_model ?? "");
  }, [
    activeBot?.id,
    activeBot?.provider,
    activeBot?.model,
    activeBot?.budget?.daily_token_cap,
    activeBot?.budget?.daily_usd_cap,
    activeBot?.budget?.escalation_provider,
    activeBot?.budget?.escalation_model,
  ]);

  const showNotice = (msg: string) => {
    setNotice(msg);
    window.setTimeout(() => {
      setNotice((prev) => (prev === msg ? null : prev));
    }, 3000);
  };

  const handleSaveKey = async (targetProvider: ProviderKind) => {
    const rawKey = (keyDrafts[targetProvider] ?? "").trim();
    if (!rawKey || busyProvider) return;
    setBusyProvider(targetProvider);
    setError(null);
    setNotice(null);
    try {
      await onSetProviderKey(targetProvider, rawKey);
      // Clear key immediately so it is never held or echoed in UI state.
      setKeyDrafts((prev) => ({ ...prev, [targetProvider]: "" }));
      await loadStatus();
      showNotice(
        `${PROVIDER_LABELS[targetProvider]} key stored in OS Keychain.`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyProvider(null);
    }
  };

  const handleDeleteKey = async (targetProvider: ProviderKind) => {
    if (busyProvider) return;
    setBusyProvider(targetProvider);
    setError(null);
    setNotice(null);
    try {
      await onDeleteProviderKey(targetProvider);
      setKeyDrafts((prev) => ({ ...prev, [targetProvider]: "" }));
      await loadStatus();
      showNotice(
        `${PROVIDER_LABELS[targetProvider]} key removed from OS Keychain.`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyProvider(null);
    }
  };

  const handleSaveBotRouting = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeBot || savingBot) return;

    const trimmedModel = model.trim();
    if (!trimmedModel) return;

    const trimmedTokenCap = dailyTokenCap.trim();
    let parsedTokenCap: number | null = null;
    if (trimmedTokenCap !== "") {
      const n = Number.parseInt(trimmedTokenCap, 10);
      if (!Number.isFinite(n) || n <= 0) {
        setError("Daily token cap must be a positive integer.");
        return;
      }
      parsedTokenCap = n;
    }

    const trimmedUsdCap = dailyUsdCap.trim();
    let parsedUsdCap: number | null = null;
    if (trimmedUsdCap !== "") {
      const n = Number.parseFloat(trimmedUsdCap);
      if (!Number.isFinite(n) || n < 0) {
        setError("Daily USD cap must be a non-negative number.");
        return;
      }
      parsedUsdCap = n;
    }

    const trimmedEscModel = escalationModel.trim();
    const payload: UpdateBotModelRequest = {
      provider,
      model: trimmedModel,
      daily_token_cap: parsedTokenCap,
      daily_usd_cap: parsedUsdCap,
      escalation_provider: escalationProvider === "" ? null : escalationProvider,
      escalation_model:
        escalationProvider === "" || !trimmedEscModel ? null : trimmedEscModel,
    };

    setSavingBot(true);
    setError(null);
    setNotice(null);
    try {
      await onUpdateBotModel(activeBot.id, payload);
      await loadStatus();
      showNotice(
        `Updated ${activeBot.name} routing to ${PROVIDER_LABELS[provider]} / ${trimmedModel}.`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSavingBot(false);
    }
  };

  const selectedProviderStatus = status?.providers.find(
    (p) => p.provider === provider,
  );
  const selectedProviderMissingKey = Boolean(
    selectedProviderStatus &&
      selectedProviderStatus.requires_key &&
      !selectedProviderStatus.configured,
  );

  return (
    <section
      className="inline-drawer inline-drawer-scrollable"
      aria-label="Model routing and budget"
    >
      <div className="inline-drawer-inner">
        <div className="inline-drawer-header">
          <div className="drawer-title-group">
            <SlidersHorizontal size={13} strokeWidth={1.6} aria-hidden="true" />
            <span className="drawer-title">Models &amp; budget</span>
          </div>
          <div className="model-drawer-header-actions">
            <button
              type="button"
              className="icon-btn-subtle"
              onClick={() => void loadStatus()}
              disabled={loading}
              aria-label="Refresh provider status"
              title="Refresh provider status and daily spend (GET /api/providers/status)"
            >
              <RefreshCw
                size={13}
                strokeWidth={1.6}
                className={loading ? "spin-icon" : undefined}
              />
            </button>
            <button
              type="button"
              className="icon-btn-subtle"
              onClick={onClose}
              aria-label="Close models drawer"
            >
              <X size={14} strokeWidth={1.6} />
            </button>
          </div>
        </div>

        {error && (
          <div className="drawer-error-banner" role="alert">
            <AlertTriangle size={14} strokeWidth={1.6} aria-hidden="true" />
            <span className="mono">{error}</span>
          </div>
        )}

        {notice && (
          <div className="drawer-success-banner" role="status" aria-live="polite">
            <Check size={13} strokeWidth={1.8} aria-hidden="true" />
            <span>{notice}</span>
          </div>
        )}

        <OnboardingDrawer
          activeBot={activeBot}
          onGetOnboardingModels={onGetOnboardingModels}
          onPullModel={onPullModel}
          onUpdateBotModel={onUpdateBotModel}
          onClose={onClose}
        />

        {/* Section 1 — Provider Vault & Daily Spend */}
        <div className="model-drawer-section">
          <div className="model-section-header">
            <span className="model-section-title">
              Provider vault &amp; daily spend
            </span>
            {status && (
              <div className="model-spend-summary mono tabular">
                <span>UTC {status.date_utc}</span>
                <span className="chat-header-sep" aria-hidden="true">
                  ·
                </span>
                <span>{formatTokens(status.total_tokens)} tok</span>
                <span className="chat-header-sep" aria-hidden="true">
                  ·
                </span>
                <span className="text-primary">
                  {formatUsd(status.total_usd)}
                </span>
              </div>
            )}
          </div>

          <div className="provider-list">
            {loading && !status ? (
              <div className="schedules-empty">
                <Loader2
                  size={13}
                  strokeWidth={1.6}
                  className="spin-icon"
                  aria-hidden="true"
                />
                <span>Loading provider status…</span>
              </div>
            ) : (
              (status?.providers ?? []).map((item) => {
                const label = PROVIDER_LABELS[item.provider] ?? item.provider;
                const isBusy = busyProvider === item.provider;
                const draft = keyDrafts[item.provider] ?? "";
                const inputId = `provider-key-${item.provider}`;

                return (
                  <div key={item.provider} className="provider-row">
                    <div className="provider-row-top">
                      <div className="provider-identity">
                        <span className="provider-name">{label}</span>
                        {!item.requires_key && (
                          <span className="provider-local-tag">Local</span>
                        )}
                        <span
                          className={`provider-status-pill ${
                            item.configured
                              ? "provider-pill-configured"
                              : "provider-pill-required"
                          }`}
                        >
                          <span
                            className={`memory-pill-dot ${
                              item.configured
                                ? "memory-dot-emerald"
                                : "provider-dot-muted"
                            }`}
                            aria-hidden="true"
                          />
                          <span>
                            {item.configured ? "Configured" : "Key required"}
                          </span>
                        </span>
                      </div>

                      <div className="provider-spend mono tabular">
                        <span>{formatTokens(item.daily_tokens)} tok</span>
                        <span className="chat-header-sep" aria-hidden="true">
                          ·
                        </span>
                        <span>{formatUsd(item.daily_usd)}</span>
                      </div>
                    </div>

                    <div
                      className="provider-endpoint mono"
                      title={item.endpoint}
                    >
                      {item.endpoint}
                    </div>

                    {item.requires_key && (
                      <div className="provider-key-controls">
                        <label
                          className="sr-only"
                          htmlFor={inputId}
                        >
                          {label} API key
                        </label>
                        <input
                          id={inputId}
                          name={`api_key_${item.provider}`}
                          type="password"
                          className="drawer-input mono provider-key-input"
                          value={draft}
                          onChange={(e) =>
                            setKeyDrafts((prev) => ({
                              ...prev,
                              [item.provider]: e.target.value,
                            }))
                          }
                          onKeyDown={(e) => {
                            if (e.key === "Enter") {
                              e.preventDefault();
                              void handleSaveKey(item.provider);
                            }
                          }}
                          placeholder={
                            item.configured
                              ? "Replace API key (OS Keychain)…"
                              : "Enter API key (saved to OS Keychain)…"
                          }
                          autoComplete="new-password"
                          spellCheck={false}
                          disabled={isBusy}
                        />
                        <button
                          type="button"
                          className="btn-xs btn-primary"
                          disabled={isBusy || !draft.trim()}
                          onClick={() => void handleSaveKey(item.provider)}
                          title={`Store ${label} API key in OS Keychain (POST /api/providers/${item.provider}/key)`}
                        >
                          {isBusy ? (
                            <Loader2
                              size={11}
                              strokeWidth={1.8}
                              className="spin-icon"
                              aria-hidden="true"
                            />
                          ) : (
                            <KeyRound
                              size={11}
                              strokeWidth={1.6}
                              aria-hidden="true"
                            />
                          )}
                          <span>Save key</span>
                        </button>
                        {item.configured && (
                          <button
                            type="button"
                            className="btn-xs btn-ghost provider-remove-btn"
                            disabled={isBusy}
                            onClick={() => void handleDeleteKey(item.provider)}
                            title={`Remove ${label} API key from OS Keychain (DELETE /api/providers/${item.provider}/key)`}
                          >
                            <Trash2
                              size={11}
                              strokeWidth={1.6}
                              aria-hidden="true"
                            />
                            <span>Remove key</span>
                          </button>
                        )}
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </div>
        </div>

        {/* Section 2 — Active Bot Routing & Caps */}
        <form
          className="model-bot-form"
          onSubmit={(e) => void handleSaveBotRouting(e)}
        >
          <div className="model-section-header">
            <span className="model-section-title">
              Active bot routing &amp; caps
            </span>
            {activeBot && (
              <span className="model-bot-target mono">
                {activeBot.name} ({activeBot.id})
              </span>
            )}
          </div>

          {!activeBot ? (
            <div className="schedules-empty">
              Select an agent from the roster to configure its model provider,
              daily spend caps, and escalation target.
            </div>
          ) : (
            <>
              <div className="drawer-grid-2">
                <label className="drawer-field" htmlFor="bot-routing-provider">
                  <span className="drawer-label">Provider</span>
                  <select
                    id="bot-routing-provider"
                    name="provider"
                    className="drawer-select mono"
                    value={provider}
                    onChange={(e) =>
                      setProvider(e.target.value as ProviderKind)
                    }
                    disabled={savingBot}
                  >
                    {ALL_PROVIDERS.map((p) => (
                      <option key={p} value={p}>
                        {PROVIDER_LABELS[p]}
                        {p === "ollama" ? " (local)" : ""}
                      </option>
                    ))}
                  </select>
                </label>

                <label className="drawer-field" htmlFor="bot-routing-model">
                  <span className="drawer-label">Model</span>
                  <input
                    id="bot-routing-model"
                    name="model"
                    type="text"
                    className="drawer-input mono"
                    value={model}
                    onChange={(e) => setModel(e.target.value)}
                    placeholder={MODEL_PLACEHOLDERS[provider]}
                    disabled={savingBot}
                    spellCheck={false}
                    required
                  />
                </label>
              </div>

              <div className="drawer-grid-2">
                <label className="drawer-field" htmlFor="bot-routing-token-cap">
                  <span className="drawer-label">
                    Daily token cap (optional)
                  </span>
                  <input
                    id="bot-routing-token-cap"
                    name="daily_token_cap"
                    type="number"
                    min={1}
                    step={1000}
                    className="drawer-input mono tabular"
                    value={dailyTokenCap}
                    onChange={(e) => setDailyTokenCap(e.target.value)}
                    placeholder="Unlimited"
                    disabled={savingBot}
                  />
                </label>

                <label className="drawer-field" htmlFor="bot-routing-usd-cap">
                  <span className="drawer-label">Daily USD cap (optional)</span>
                  <input
                    id="bot-routing-usd-cap"
                    name="daily_usd_cap"
                    type="number"
                    min={0}
                    step={0.05}
                    className="drawer-input mono tabular"
                    value={dailyUsdCap}
                    onChange={(e) => setDailyUsdCap(e.target.value)}
                    placeholder="Unlimited"
                    disabled={savingBot}
                  />
                </label>
              </div>

              <div className="drawer-grid-2">
                <label
                  className="drawer-field"
                  htmlFor="bot-routing-esc-provider"
                >
                  <span className="drawer-label">
                    Escalation provider (optional)
                  </span>
                  <select
                    id="bot-routing-esc-provider"
                    name="escalation_provider"
                    className="drawer-select mono"
                    value={escalationProvider}
                    onChange={(e) => {
                      const next = e.target.value as ProviderKind | "";
                      setEscalationProvider(next);
                      if (next === "") {
                        setEscalationModel("");
                      }
                    }}
                    disabled={savingBot}
                  >
                    <option value="">None</option>
                    {ALL_PROVIDERS.map((p) => (
                      <option key={p} value={p}>
                        {PROVIDER_LABELS[p]}
                        {p === "ollama" ? " (local)" : ""}
                      </option>
                    ))}
                  </select>
                </label>

                <label className="drawer-field" htmlFor="bot-routing-esc-model">
                  <span className="drawer-label">
                    Escalation model (optional)
                  </span>
                  <input
                    id="bot-routing-esc-model"
                    name="escalation_model"
                    type="text"
                    className="drawer-input mono"
                    value={escalationModel}
                    onChange={(e) => setEscalationModel(e.target.value)}
                    placeholder={
                      escalationProvider
                        ? MODEL_PLACEHOLDERS[escalationProvider]
                        : "Select escalation provider first"
                    }
                    disabled={savingBot || escalationProvider === ""}
                    spellCheck={false}
                  />
                </label>
              </div>

              <div className="model-bot-footer">
                <span className="model-bot-footer-note">
                  {selectedProviderMissingKey
                    ? `${PROVIDER_LABELS[provider]} key is not yet configured in the vault above.`
                    : "Changes apply immediately to subsequent turns."}
                </span>
                <button
                  type="submit"
                  className="btn-sm btn-primary"
                  disabled={savingBot || !model.trim()}
                >
                  {savingBot && (
                    <Loader2
                      size={13}
                      strokeWidth={1.8}
                      className="spin-icon"
                      aria-hidden="true"
                    />
                  )}
                  <span>{savingBot ? "Saving…" : "Save routing"}</span>
                </button>
              </div>
            </>
          )}
        </form>
      </div>
    </section>
  );
}
