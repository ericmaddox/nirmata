import { useEffect, useState } from "react";
import { Pencil } from "lucide-react";
import { getEffectiveAuthHeader, normalizeBaseUrl } from "../api";
import { BotAvatarSvg } from "../avatar/BotAvatarSvg";
import { defaultRecipeForBot } from "../avatar/botAvatarPresets";
import type { BotAvatarRecipe } from "../types";

interface BotAvatarProps {
  botId: string;
  botName?: string;
  avatarVersion?: string | null;
  avatarRecipe?: BotAvatarRecipe | null;
  daemonUrl?: string;
  size?: number;
  className?: string;
  onEdit?: () => void;
}

// Bounded 32-entry LRU cache of authenticated blob: URLs keyed by `${baseUrl}|${botId}|${version}`.
const AVATAR_BLOB_CACHE_MAX = 32;
const avatarBlobCache = new Map<string, string>();
const avatarInflight = new Map<string, Promise<string | null>>();

function getCachedAvatarBlobUrl(key: string): string | undefined {
  const cached = avatarBlobCache.get(key);
  if (cached !== undefined) {
    // Refresh recency in Map iteration order (oldest entry stays first).
    avatarBlobCache.delete(key);
    avatarBlobCache.set(key, cached);
  }
  return cached;
}

function setCachedAvatarBlobUrl(key: string, objectUrl: string): void {
  if (avatarBlobCache.has(key)) {
    avatarBlobCache.delete(key);
  }
  avatarBlobCache.set(key, objectUrl);
  while (avatarBlobCache.size > AVATAR_BLOB_CACHE_MAX) {
    const oldest = avatarBlobCache.entries().next();
    if (oldest.done) break;
    const [oldestKey, oldestUrl] = oldest.value;
    avatarBlobCache.delete(oldestKey);
    URL.revokeObjectURL(oldestUrl);
  }
}

async function fetchAuthenticatedAvatarBlobUrl(
  baseUrl: string,
  botId: string,
  version: string,
): Promise<string | null> {
  const norm = normalizeBaseUrl(baseUrl);
  const key = `${norm}|${botId}|${version}`;
  const cached = getCachedAvatarBlobUrl(key);
  if (cached) return cached;

  const existing = avatarInflight.get(key);
  if (existing) return existing;

  const promise = (async () => {
    try {
      const headers = getEffectiveAuthHeader(norm);
      const res = await fetch(
        `${norm}/api/bots/${encodeURIComponent(botId)}/avatar?v=${encodeURIComponent(version)}`,
        { headers },
      );
      if (!res.ok) return null;
      const blob = await res.blob();
      const objectUrl = URL.createObjectURL(blob);
      setCachedAvatarBlobUrl(key, objectUrl);
      return objectUrl;
    } catch {
      return null;
    } finally {
      avatarInflight.delete(key);
    }
  })();

  avatarInflight.set(key, promise);
  return promise;
}

export function BotAvatar({
  botId,
  botName,
  avatarVersion,
  avatarRecipe,
  daemonUrl,
  size = 30,
  className = "",
  onEdit,
}: BotAvatarProps) {
  const [blobUrl, setBlobUrl] = useState<string | null>(() => {
    if (!avatarVersion || !daemonUrl) return null;
    const key = `${normalizeBaseUrl(daemonUrl)}|${botId}|${avatarVersion}`;
    return getCachedAvatarBlobUrl(key) ?? null;
  });

  useEffect(() => {
    if (!avatarVersion || !daemonUrl) {
      setBlobUrl(null);
      return;
    }
    let cancelled = false;
    void fetchAuthenticatedAvatarBlobUrl(daemonUrl, botId, avatarVersion).then(
      (url) => {
        if (!cancelled) {
          setBlobUrl(url);
        }
      },
    );
    return () => {
      cancelled = true;
    };
  }, [daemonUrl, botId, avatarVersion]);

  const recipe = avatarRecipe ?? defaultRecipeForBot(botId);

  const visual = blobUrl ? (
    <img
      src={blobUrl}
      alt={botName ? `${botName} avatar` : `${botId} avatar`}
      width={size}
      height={size}
      className="bot-avatar-img"
      draggable={false}
    />
  ) : (
    <BotAvatarSvg recipe={recipe} size={size} className="bot-avatar-svg" />
  );

  if (onEdit) {
    return (
      <span
        className={`bot-avatar-frame bot-avatar-editable ${className}`}
        style={{ width: size, height: size }}
      >
        {visual}
        <button
          type="button"
          className="bot-avatar-edit-overlay"
          aria-label={`Customize ${botName ?? botId} avatar`}
          title={`Customize ${botName ?? botId} avatar`}
          onClick={(e) => {
            e.stopPropagation();
            onEdit();
          }}
        >
          <Pencil size={Math.max(10, Math.round(size * 0.36))} strokeWidth={2} />
        </button>
      </span>
    );
  }

  return (
    <span
      className={`bot-avatar-frame ${className}`}
      style={{ width: size, height: size }}
      aria-hidden="true"
    >
      {visual}
    </span>
  );
}
