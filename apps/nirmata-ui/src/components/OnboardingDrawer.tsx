import { useCallback, useEffect, useState } from "react";
import { AlertTriangle, Check, Download, Loader2, Sparkles, X } from "lucide-react";
import type {
  BotSummary,
  ModelFit,
  OnboardingModelOption,
  OnboardingModelsResponse,
  PullModelResponse,
  UpdateBotModelRequest,
  UpdateBotModelResponse,
} from "../types";

const FIT_LABELS: Record<ModelFit, string> = {
  fits: "Fits comfortably",
  tight: "Tight fit",
  too_big: "Too big for this machine",
  unknown: "RAM unknown",
};

interface OnboardingDrawerProps {
  activeBot: BotSummary | null;
  onGetOnboardingModels: () => Promise<OnboardingModelsResponse>;
  onPullModel: (model: string) => Promise<PullModelResponse>;
  onUpdateBotModel: (
    botId: string,
    payload: UpdateBotModelRequest,
  ) => Promise<UpdateBotModelResponse>;
  onClose: () => void;
}

export function OnboardingDrawer({
  activeBot,
  onGetOnboardingModels,
  onPullModel,
  onUpdateBotModel,
  onClose,
}: OnboardingDrawerProps) {
  const [data, setData] = useState<OnboardingModelsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busyTag, setBusyTag] = useState<string | null>(null);
  const [customTag, setCustomTag] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setData(await onGetOnboardingModels());
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [onGetOnboardingModels]);

  useEffect(() => {
    void load();
  }, [load]);

  const useModel = useCallback(
    async (tag: string) => {
      if (!activeBot) {
        setError("Select a bot first, then choose a model for it.");
        return;
      }
      setBusyTag(tag);
      setError(null);
      setNotice(null);
      try {
        await onUpdateBotModel(activeBot.id, { provider: "ollama", model: tag });
        setNotice(`${activeBot.name} now uses ${tag}.`);
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      } finally {
        setBusyTag(null);
      }
    },
    [activeBot, onUpdateBotModel],
  );

  const downloadModel = useCallback(
    async (tag: string) => {
      setBusyTag(tag);
      setError(null);
      setNotice(null);
      try {
        await onPullModel(tag);
        setNotice(`${tag} downloaded. You can use it now.`);
        await load();
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      } finally {
        setBusyTag(null);
      }
    },
    [load, onPullModel],
  );

  const renderOption = (option: OnboardingModelOption) => {
    const busy = busyTag === option.tag;
    const isCurrent =
      (activeBot?.provider === "ollama" || !activeBot?.provider) &&
      activeBot?.model === option.tag;
    return (
      <div key={option.tag} className="provider-row">
        <div className="provider-row-top">
          <div className="provider-identity">
            <span className="provider-name">{option.display_name}</span>
            <span className="provider-endpoint mono">{option.tag}</span>
          </div>
          {option.recommended && (
            <span className="btn-ghost btn-xs">
              <Sparkles size={11} strokeWidth={1.8} aria-hidden="true" /> Recommended
            </span>
          )}
        </div>
        <p className="inline-drawer-hint">{option.note}</p>
        <p className="inline-drawer-hint">
          Download {option.download_gb.toFixed(1)} GB · uses about{" "}
          {option.memory_gb.toFixed(1)} GB RAM · {FIT_LABELS[option.fit]}
          {option.fit === "too_big" && (
            <>
              {" "}
              <AlertTriangle size={11} strokeWidth={1.8} aria-hidden="true" /> expect
              swapping or load failure
            </>
          )}
        </p>
        <div className="inline-drawer-footer-actions">
          {option.installed ? (
            <button
              type="button"
              className="btn-primary btn-sm"
              disabled={busy || isCurrent}
              onClick={() => void useModel(option.tag)}
            >
              {busy ? (
                <Loader2 size={13} className="spin-icon" aria-hidden="true" />
              ) : isCurrent ? (
                <Check size={13} aria-hidden="true" />
              ) : null}
              {isCurrent ? "In use" : `Use for ${activeBot?.name ?? "bot"}`}
            </button>
          ) : (
            <button
              type="button"
              className="btn-primary btn-sm"
              disabled={busy || !data?.ollama_reachable}
              onClick={() => void downloadModel(option.tag)}
            >
              {busy ? (
                <Loader2 size={13} className="spin-icon" aria-hidden="true" />
              ) : (
                <Download size={13} aria-hidden="true" />
              )}
              {busy ? "Downloading..." : "Download"}
            </button>
          )}
        </div>
      </div>
    );
  };

  return (
    <section
      className="inline-drawer inline-drawer-scrollable"
      aria-label="Choose a local model"
    >
      <div className="inline-drawer-inner">
        <div className="inline-drawer-header">
          <div className="drawer-title-group">
            <Sparkles size={13} strokeWidth={1.6} aria-hidden="true" />
            <span className="drawer-title">Choose a local model</span>
          </div>
          <button
            type="button"
            className="icon-btn-subtle"
            onClick={onClose}
            aria-label="Close model picker"
          >
            <X size={13} strokeWidth={1.6} aria-hidden="true" />
          </button>
        </div>

        <p className="inline-drawer-hint">
          {data && data.total_ram_gb > 0
            ? `This machine has ${data.total_ram_gb.toFixed(0)} GB of RAM. `
            : "RAM detection unavailable. "}
          Nothing is set automatically; you choose per bot.
        </p>
        {data && !data.ollama_reachable && (
          <div className="drawer-error-banner" role="alert">
            Ollama is not reachable at {data.ollama_url ?? "http://127.0.0.1:11434"}.
            Start Ollama to download or detect installed models.
          </div>
        )}
        {error && (
          <div className="drawer-error-banner" role="alert">
            {error}
          </div>
        )}
        {notice && (
          <div className="drawer-success-banner" role="status" aria-live="polite">
            {notice}
          </div>
        )}

        {loading ? (
          <p className="inline-drawer-hint">
            <Loader2 size={13} className="spin-icon" aria-hidden="true" /> Checking
            this machine...
          </p>
        ) : (
          data?.models.map(renderOption)
        )}

        <div className="drawer-field">
          <label className="drawer-label" htmlFor="onboarding-custom-tag">
            Other Ollama model tag
          </label>
          <input
            id="onboarding-custom-tag"
            className="drawer-input mono"
            value={customTag}
            onChange={(e) => setCustomTag(e.target.value)}
            placeholder="e.g. qwen2.5-coder:7b"
          />
          <div className="inline-drawer-footer-actions">
            <button
              type="button"
              className="btn-primary btn-sm"
              disabled={!customTag.trim() || busyTag !== null || !data?.ollama_reachable}
              onClick={() => void downloadModel(customTag.trim())}
            >
              <Download size={13} aria-hidden="true" /> Download custom model
            </button>
            <button
              type="button"
              className="btn-primary btn-sm"
              disabled={!customTag.trim() || busyTag !== null}
              onClick={() => void useModel(customTag.trim())}
            >
              Use custom model
            </button>
          </div>
        </div>
      </div>
    </section>
  );
}
