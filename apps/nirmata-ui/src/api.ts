import type {
  ApprovalMode,
  BotKillResponse,
  BotMcpResponse,
  BotMemoryResponse,
  BotResetResponse,
  BotSchedule,
  BotSessionResponse,
  BotSnapshotsResponse,
  BotSummary,
  BotTapeResponse,
  ClearTaintResponse,
  ConnectionState,
  CreateBotRequest,
  CreateScheduleRequest,
  CreateSnapshotResponse,
  DaemonEvent,
  DeleteMemoryResponse,
  DeleteScheduleResponse,
  GlobalKillResponse,
  GlobalResetResponse,
  HandoffRequest,
  HarvestedEvalResponse,
  HealthResponse,
  MemoryKind,
  MemorySearchResponse,
  MorningReport,
  OnboardingModelsResponse,
  PullModelResponse,
  PinMcpToolResponse,
  PromoteMemoryResponse,
  ProviderKeyResponse,
  ProviderKind,
  ProvidersStatusResponse,
  RollbackSnapshotResponse,
  SetApprovalModeResponse,
  ToggleSkillResponse,
  TurnResult,
  UpdateBotAvatarRequest,
  UpdateBotAvatarResponse,
  UpdateBotModelRequest,
  UpdateBotModelResponse,
} from "./types";

export const DEFAULT_DAEMON_URL = "http://127.0.0.1:7742";

export function normalizeBaseUrl(raw: string): string {
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (!trimmed) {
    return DEFAULT_DAEMON_URL;
  }
  if (/^https?:\/\//i.test(trimmed)) {
    return trimmed;
  }
  return `http://${trimmed}`;
}

export const DAEMON_TOKEN_STORAGE_KEY = "nirmata_daemon_token";

interface TauriInternals {
  invoke?: <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
}

declare global {
  interface Window {
    __TAURI_INTERNALS__?: TauriInternals;
  }
}

/// Ephemeral per-launch bearer token fetched once from the embedded Tauri daemon.
/// Held strictly in memory (never written to `localStorage` or disk) and only sent
/// to `DEFAULT_DAEMON_URL`.
let embeddedDaemonToken: string | null = null;
let embeddedTokenPromise: Promise<string | null> | null = null;

export function initEmbeddedDaemonToken(): Promise<string | null> {
  if (embeddedTokenPromise) {
    return embeddedTokenPromise;
  }
  const invoke =
    typeof window !== "undefined" ? window.__TAURI_INTERNALS__?.invoke : undefined;
  if (typeof invoke !== "function") {
    embeddedTokenPromise = Promise.resolve(null);
    return embeddedTokenPromise;
  }
  embeddedTokenPromise = invoke<string | null>("get_embedded_daemon_token")
    .then((token) => {
      const trimmed = typeof token === "string" ? token.trim() : "";
      embeddedDaemonToken = trimmed || null;
      return embeddedDaemonToken;
    })
    .catch(() => {
      embeddedDaemonToken = null;
      return null;
    });
  return embeddedTokenPromise;
}

/// Optional user-configured daemon bearer token (`localStorage` key `nirmata_daemon_token`).
/// Auth applies whenever `NIRMATA_DAEMON_TOKEN` is set on an external daemon, including on loopback.
export function daemonToken(): string | null {
  try {
    const t = window.localStorage.getItem(DAEMON_TOKEN_STORAGE_KEY);
    return t && t.trim() ? t.trim() : null;
  } catch {
    return null;
  }
}

/// Returns the effective bearer token for `baseUrl`: the in-memory embedded Tauri
/// token when targeting `DEFAULT_DAEMON_URL`, otherwise any user-configured token.
function effectiveDaemonToken(baseUrl: string): string | null {
  if (normalizeBaseUrl(baseUrl) === DEFAULT_DAEMON_URL && embeddedDaemonToken) {
    return embeddedDaemonToken;
  }
  return daemonToken();
}

export function getEffectiveAuthHeader(
  baseUrl: string,
): Record<string, string> {
  const token = effectiveDaemonToken(baseUrl);
  return token ? { Authorization: `Bearer ${token}` } : {};
}

/// Saves the trimmed daemon bearer token, or removes the key when cleared.
export function setDaemonToken(raw: string): void {
  try {
    const trimmed = raw.trim();
    if (trimmed) {
      window.localStorage.setItem(DAEMON_TOKEN_STORAGE_KEY, trimmed);
    } else {
      window.localStorage.removeItem(DAEMON_TOKEN_STORAGE_KEY);
    }
  } catch {
    // Ignore storage write errors.
  }
}

export function deriveWsUrl(baseUrl: string): string {
  const normalized = normalizeBaseUrl(baseUrl);
  if (normalized.startsWith("https://")) {
    return `wss://${normalized.slice("https://".length)}/api/ws`;
  }
  if (normalized.startsWith("http://")) {
    return `ws://${normalized.slice("http://".length)}/api/ws`;
  }
  return `ws://${normalized}/api/ws`;
}

function wsUrlWithToken(baseUrl: string): string {
  const url = deriveWsUrl(baseUrl);
  const token = effectiveDaemonToken(baseUrl);
  return token ? `${url}?token=${encodeURIComponent(token)}` : url;
}

export function formatFriendlyDaemonError(
  detail: string,
  baseUrl: string,
): string {
  const lower = detail.toLowerCase();
  if (
    lower.includes("failed to fetch") ||
    lower.includes("networkerror") ||
    lower.includes("load failed")
  ) {
    return `Could not reach Nirmata daemon at ${normalizeBaseUrl(baseUrl)}. Relaunch Nirmata or start \`nirmata-cli daemon\`.`;
  }
  if (
    (lower.includes("11434") || lower.includes("ollama")) &&
    (lower.includes("connection refused") ||
      lower.includes("error sending request") ||
      lower.includes("connect"))
  ) {
    return "Local Ollama runtime is not reachable on 127.0.0.1:11434. Start Ollama (`ollama serve`) or open Models to configure a cloud provider.";
  }
  if (lower.includes("not found") && lower.includes("model")) {
    return `${detail} — open the Models drawer to pull this model or switch to an installed one.`;
  }
  return detail;
}

async function requestJson<T>(
  baseUrl: string,
  path: string,
  init?: RequestInit,
): Promise<T> {
  await initEmbeddedDaemonToken();
  const url = `${normalizeBaseUrl(baseUrl)}${path}`;
  const token = effectiveDaemonToken(baseUrl);
  let res: Response;
  try {
    res = await fetch(url, {
      ...init,
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(init?.headers ?? {}),
      },
    });
  } catch (err) {
    const raw = err instanceof Error ? err.message : String(err);
    throw new Error(formatFriendlyDaemonError(raw, baseUrl));
  }

  if (!res.ok) {
    if (res.status === 401) {
      throw new Error(
        "Daemon authentication required (401). Click the daemon URL in the top bar to enter NIRMATA_DAEMON_TOKEN.",
      );
    }
    let detail = `${res.status} ${res.statusText}`;
    try {
      const text = await res.text();
      if (text) {
        try {
          const parsed = JSON.parse(text) as { error?: string; message?: string };
          detail = parsed.error ?? parsed.message ?? text;
        } catch {
          detail = text;
        }
      }
    } catch {
      // Ignore body read failures and fall back to status line.
    }
    throw new Error(formatFriendlyDaemonError(detail, baseUrl));
  }

  return (await res.json()) as T;
}

export class DaemonApiClient {
  private readonly baseUrl: string;

  constructor(baseUrl: string = DEFAULT_DAEMON_URL) {
    this.baseUrl = normalizeBaseUrl(baseUrl);
  }

  getHealth(): Promise<HealthResponse> {
    return requestJson<HealthResponse>(this.baseUrl, "/api/health");
  }

  exportDiagnostics(): Promise<Record<string, unknown>> {
    return requestJson<Record<string, unknown>>(
      this.baseUrl,
      "/api/diagnostics/export",
      { method: "POST" },
    );
  }

  listBots(): Promise<BotSummary[]> {
    return requestJson<BotSummary[]>(this.baseUrl, "/api/bots");
  }

  createBot(req: CreateBotRequest): Promise<BotSummary> {
    return requestJson<BotSummary>(this.baseUrl, "/api/bots", {
      method: "POST",
      body: JSON.stringify(req),
    });
  }

  getSession(botId: string): Promise<BotSessionResponse> {
    return requestJson<BotSessionResponse>(
      this.baseUrl,
      `/api/bots/${encodeURIComponent(botId)}/session`,
    );
  }

  getBotPages(botId: string): Promise<import("./types").BotPagesResponse> {
    return requestJson<import("./types").BotPagesResponse>(
      this.baseUrl,
      `/api/bots/${encodeURIComponent(botId)}/pages`,
    );
  }

  getBotPageContent(
    botId: string,
    path: string,
  ): Promise<import("./types").BotPageContentResponse> {
    return requestJson<import("./types").BotPageContentResponse>(
      this.baseUrl,
      `/api/bots/${encodeURIComponent(botId)}/pages/content?path=${encodeURIComponent(path)}`,
    );
  }

  clearBotTaint(botId: string): Promise<ClearTaintResponse> {
    return requestJson<ClearTaintResponse>(
      this.baseUrl,
      `/api/bots/${encodeURIComponent(botId)}/taint/clear`,
      {
        method: "POST",
      },
    );
  }

  setApprovalMode(
    botId: string,
    approvalMode: ApprovalMode,
  ): Promise<SetApprovalModeResponse> {
    return requestJson<SetApprovalModeResponse>(
      this.baseUrl,
      `/api/bots/${encodeURIComponent(botId)}/approval-mode`,
      {
        method: "POST",
        body: JSON.stringify({ approval_mode: approvalMode }),
      },
    );
  }

  toggleSkill(
    botId: string,
    skill: string,
    enabled?: boolean,
  ): Promise<ToggleSkillResponse> {
    const body = enabled === undefined ? {} : { enabled };
    return requestJson<ToggleSkillResponse>(
      this.baseUrl,
      `/api/bots/${encodeURIComponent(botId)}/skills/${encodeURIComponent(skill)}/toggle`,
      {
        method: "POST",
        body: JSON.stringify(body),
      },
    );
  }

  sendChat(botId: string, message: string): Promise<TurnResult> {
    return requestJson<TurnResult>(
      this.baseUrl,
      `/api/bots/${encodeURIComponent(botId)}/chat`,
      {
        method: "POST",
        body: JSON.stringify({ message }),
      },
    );
  }

  getTeamSession(): Promise<{ messages: import("./types").TeamRoomMessage[] }> {
    return requestJson<{ messages: import("./types").TeamRoomMessage[] }>(
      this.baseUrl,
      "/api/team/session",
    );
  }

  sendTeamChat(
    message: string,
  ): Promise<{ messages: import("./types").TeamRoomMessage[] }> {
    return requestJson<{ messages: import("./types").TeamRoomMessage[] }>(
      this.baseUrl,
      "/api/team/chat",
      {
        method: "POST",
        body: JSON.stringify({ message }),
      },
    );
  }

  resetTeamRoom(): Promise<{ reset: boolean }> {
    return requestJson<{ reset: boolean }>(this.baseUrl, "/api/team/reset", {
      method: "POST",
    });
  }

  approveToken(token: string, remember?: "allow"): Promise<TurnResult> {
    return requestJson<TurnResult>(
      this.baseUrl,
      `/api/approvals/${encodeURIComponent(token)}/approve`,
      {
        method: "POST",
        body: JSON.stringify(remember ? { remember } : {}),
      },
    );
  }

  denyToken(token: string, remember?: "block"): Promise<TurnResult> {
    return requestJson<TurnResult>(
      this.baseUrl,
      `/api/approvals/${encodeURIComponent(token)}/deny`,
      {
        method: "POST",
        body: JSON.stringify(remember ? { remember } : {}),
      },
    );
  }

  getBotRules(botId: string): Promise<import("./types").BotRulesResponse> {
    return requestJson<import("./types").BotRulesResponse>(
      this.baseUrl,
      `/api/bots/${encodeURIComponent(botId)}/rules`,
    );
  }

  deleteBotRule(
    botId: string,
    kind: "allow" | "block",
    rule: string,
  ): Promise<import("./types").BotRulesResponse> {
    return requestJson<import("./types").BotRulesResponse>(
      this.baseUrl,
      `/api/bots/${encodeURIComponent(botId)}/rules`,
      {
        method: "DELETE",
        body: JSON.stringify({ kind, rule }),
      },
    );
  }

  killBot(botId: string, reason?: string): Promise<BotKillResponse> {
    return requestJson<BotKillResponse>(
      this.baseUrl,
      `/api/bots/${encodeURIComponent(botId)}/kill`,
      {
        method: "POST",
        body: JSON.stringify(reason ? { reason } : {}),
      },
    );
  }

  killAll(reason?: string): Promise<GlobalKillResponse> {
    return requestJson<GlobalKillResponse>(this.baseUrl, "/api/kill-all", {
      method: "POST",
      body: JSON.stringify(reason ? { reason } : {}),
    });
  }

  resetBot(botId: string): Promise<BotResetResponse> {
    return requestJson<BotResetResponse>(
      this.baseUrl,
      `/api/bots/${encodeURIComponent(botId)}/reset`,
      {
        method: "POST",
      },
    );
  }

  updateBotAvatar(
    botId: string,
    payload: UpdateBotAvatarRequest,
  ): Promise<UpdateBotAvatarResponse> {
    return requestJson<UpdateBotAvatarResponse>(
      this.baseUrl,
      `/api/bots/${encodeURIComponent(botId)}/avatar`,
      {
        method: "PUT",
        body: JSON.stringify(payload),
      },
    );
  }

  deleteBotAvatar(botId: string): Promise<UpdateBotAvatarResponse> {
    return requestJson<UpdateBotAvatarResponse>(
      this.baseUrl,
      `/api/bots/${encodeURIComponent(botId)}/avatar`,
      {
        method: "DELETE",
      },
    );
  }

  resetAll(): Promise<GlobalResetResponse> {
    return requestJson<GlobalResetResponse>(this.baseUrl, "/api/reset-all", {
      method: "POST",
    });
  }

  getTape(botId: string): Promise<BotTapeResponse> {
    return requestJson<BotTapeResponse>(
      this.baseUrl,
      `/api/bots/${encodeURIComponent(botId)}/tape`,
    );
  }

  exportTapeEval(botId: string, seq: number): Promise<HarvestedEvalResponse> {
    return requestJson<HarvestedEvalResponse>(
      this.baseUrl,
      `/api/bots/${encodeURIComponent(botId)}/tape/${seq}/export-eval`,
      {
        method: "POST",
      },
    );
  }

  getBotSnapshots(botId: string): Promise<BotSnapshotsResponse> {
    return requestJson<BotSnapshotsResponse>(
      this.baseUrl,
      `/api/bots/${encodeURIComponent(botId)}/snapshots`,
    );
  }

  createBotSnapshot(botId: string): Promise<CreateSnapshotResponse> {
    return requestJson<CreateSnapshotResponse>(
      this.baseUrl,
      `/api/bots/${encodeURIComponent(botId)}/snapshots`,
      {
        method: "POST",
      },
    );
  }

  rollbackBotSnapshot(
    botId: string,
    snapshotId: string,
  ): Promise<RollbackSnapshotResponse> {
    return requestJson<RollbackSnapshotResponse>(
      this.baseUrl,
      `/api/bots/${encodeURIComponent(botId)}/snapshots/${encodeURIComponent(snapshotId)}/rollback`,
      {
        method: "POST",
      },
    );
  }

  getBotMemory(botId: string, kind?: MemoryKind): Promise<BotMemoryResponse> {
    const query = kind ? `?kind=${encodeURIComponent(kind)}` : "";
    return requestJson<BotMemoryResponse>(
      this.baseUrl,
      `/api/bots/${encodeURIComponent(botId)}/memory${query}`,
    );
  }

  searchBotMemory(
    botId: string,
    query: string,
    kind?: MemoryKind,
    limit?: number,
  ): Promise<MemorySearchResponse> {
    const params = new URLSearchParams();
    params.set("q", query);
    if (kind) {
      params.set("kind", kind);
    }
    if (limit !== undefined) {
      params.set("limit", String(limit));
    }
    return requestJson<MemorySearchResponse>(
      this.baseUrl,
      `/api/bots/${encodeURIComponent(botId)}/memory/search?${params.toString()}`,
    );
  }

  promoteBotMemory(
    botId: string,
    entryId: string,
  ): Promise<PromoteMemoryResponse> {
    return requestJson<PromoteMemoryResponse>(
      this.baseUrl,
      `/api/bots/${encodeURIComponent(botId)}/memory/${encodeURIComponent(entryId)}/promote`,
      {
        method: "POST",
      },
    );
  }

  deleteBotMemory(
    botId: string,
    entryId: string,
  ): Promise<DeleteMemoryResponse> {
    return requestJson<DeleteMemoryResponse>(
      this.baseUrl,
      `/api/bots/${encodeURIComponent(botId)}/memory/${encodeURIComponent(entryId)}`,
      {
        method: "DELETE",
      },
    );
  }

  runOvernight(botId: string, tasks: string[]): Promise<MorningReport> {
    return requestJson<MorningReport>(
      this.baseUrl,
      `/api/bots/${encodeURIComponent(botId)}/overnight`,
      {
        method: "POST",
        body: JSON.stringify({ tasks }),
      },
    );
  }

  dispatchHandoff(req: HandoffRequest): Promise<HandoffRequest> {
    return requestJson<HandoffRequest>(this.baseUrl, "/api/handoffs", {
      method: "POST",
      body: JSON.stringify(req),
    });
  }

  listSchedules(botId?: string): Promise<BotSchedule[]> {
    const query =
      botId && botId.trim()
        ? `?bot_id=${encodeURIComponent(botId.trim())}`
        : "";
    return requestJson<BotSchedule[]>(this.baseUrl, `/api/schedules${query}`);
  }

  createSchedule(req: CreateScheduleRequest): Promise<BotSchedule> {
    return requestJson<BotSchedule>(this.baseUrl, "/api/schedules", {
      method: "POST",
      body: JSON.stringify(req),
    });
  }

  toggleSchedule(id: string, enabled?: boolean): Promise<BotSchedule> {
    const body = enabled === undefined ? {} : { enabled };
    return requestJson<BotSchedule>(
      this.baseUrl,
      `/api/schedules/${encodeURIComponent(id)}/toggle`,
      {
        method: "POST",
        body: JSON.stringify(body),
      },
    );
  }

  resetSchedule(id: string): Promise<BotSchedule> {
    return requestJson<BotSchedule>(
      this.baseUrl,
      `/api/schedules/${encodeURIComponent(id)}/reset`,
      {
        method: "POST",
      },
    );
  }

  deleteSchedule(id: string): Promise<DeleteScheduleResponse> {
    return requestJson<DeleteScheduleResponse>(
      this.baseUrl,
      `/api/schedules/${encodeURIComponent(id)}`,
      {
        method: "DELETE",
      },
    );
  }

  getOnboardingModels(): Promise<OnboardingModelsResponse> {
    return requestJson<OnboardingModelsResponse>(
      this.baseUrl,
      "/api/onboarding/models",
    );
  }

  pullModel(model: string): Promise<PullModelResponse> {
    return requestJson<PullModelResponse>(this.baseUrl, "/api/onboarding/pull", {
      method: "POST",
      body: JSON.stringify({ model }),
    });
  }

  getProvidersStatus(): Promise<ProvidersStatusResponse> {
    return requestJson<ProvidersStatusResponse>(
      this.baseUrl,
      "/api/providers/status",
    );
  }

  setProviderKey(
    provider: ProviderKind,
    apiKey: string,
  ): Promise<ProviderKeyResponse> {
    return requestJson<ProviderKeyResponse>(
      this.baseUrl,
      `/api/providers/${encodeURIComponent(provider)}/key`,
      {
        method: "POST",
        body: JSON.stringify({ api_key: apiKey }),
      },
    );
  }

  deleteProviderKey(provider: ProviderKind): Promise<ProviderKeyResponse> {
    return requestJson<ProviderKeyResponse>(
      this.baseUrl,
      `/api/providers/${encodeURIComponent(provider)}/key`,
      {
        method: "DELETE",
      },
    );
  }

  updateBotModel(
    botId: string,
    payload: UpdateBotModelRequest,
  ): Promise<UpdateBotModelResponse> {
    return requestJson<UpdateBotModelResponse>(
      this.baseUrl,
      `/api/bots/${encodeURIComponent(botId)}/model`,
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
    );
  }

  getBotMcp(botId: string, discover?: boolean): Promise<BotMcpResponse> {
    const query = discover ? "?discover=true" : "";
    return requestJson<BotMcpResponse>(
      this.baseUrl,
      `/api/bots/${encodeURIComponent(botId)}/mcp${query}`,
    );
  }

  pinBotMcpTool(
    botId: string,
    server: string,
    toolName: string,
    schemaHash: string,
  ): Promise<PinMcpToolResponse> {
    return requestJson<PinMcpToolResponse>(
      this.baseUrl,
      `/api/bots/${encodeURIComponent(botId)}/mcp/${encodeURIComponent(server)}/pin`,
      {
        method: "POST",
        body: JSON.stringify({
          tool_name: toolName,
          schema_hash: schemaHash,
        }),
      },
    );
  }
}

export interface DaemonWsCallbacks {
  onEvent: (event: DaemonEvent) => void;
  onStateChange: (state: ConnectionState) => void;
}

export class DaemonWsClient {
  private readonly baseUrl: string;
  private readonly callbacks: DaemonWsCallbacks;
  private socket: WebSocket | null = null;
  private closed = false;
  private reconnectAttempt = 0;
  private reconnectTimer: number | null = null;
  private connectionGeneration = 0;

  constructor(baseUrl: string, callbacks: DaemonWsCallbacks) {
    this.baseUrl = baseUrl;
    this.callbacks = callbacks;
  }

  connect(): void {
    this.closed = false;
    if (this.reconnectTimer !== null) {
      window.clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    this.openSocket();
  }

  close(): void {
    this.closed = true;
    this.connectionGeneration += 1;
    if (this.reconnectTimer !== null) {
      window.clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    this.detachAndCloseSocket();
    this.callbacks.onStateChange("disconnected");
  }

  private detachAndCloseSocket(): void {
    if (!this.socket) {
      return;
    }
    const ws = this.socket;
    this.socket = null;
    ws.onmessage = null;
    ws.onerror = null;
    ws.onclose = null;
    if (ws.readyState === WebSocket.CONNECTING) {
      // Defer close until handshake opens to avoid browser StrictMode warning:
      // "WebSocket is closed before the connection is established."
      ws.onopen = () => {
        ws.onopen = null;
        ws.close();
      };
    } else {
      ws.onopen = null;
      if (ws.readyState === WebSocket.OPEN) {
        ws.close();
      }
    }
  }

  private openSocket(): void {
    if (this.closed) {
      return;
    }
    const gen = ++this.connectionGeneration;
    this.detachAndCloseSocket();
    this.callbacks.onStateChange("connecting");
    void initEmbeddedDaemonToken()
      .then(() => {
        if (this.closed || gen !== this.connectionGeneration) {
          return;
        }
        this.openSocketNow(gen);
      })
      .catch(() => {
        if (this.closed || gen !== this.connectionGeneration) {
          return;
        }
        this.callbacks.onStateChange("disconnected");
        this.scheduleReconnect();
      });
  }

  private openSocketNow(gen: number): void {
    if (this.closed || gen !== this.connectionGeneration) {
      return;
    }
    this.detachAndCloseSocket();

    let ws: WebSocket;
    try {
      ws = new WebSocket(wsUrlWithToken(this.baseUrl));
    } catch {
      this.scheduleReconnect();
      return;
    }

    this.socket = ws;

    ws.onopen = () => {
      if (this.closed || gen !== this.connectionGeneration) {
        ws.close();
        return;
      }
      this.reconnectAttempt = 0;
      this.callbacks.onStateChange("connected");
    };

    ws.onmessage = (msg) => {
      if (this.closed || gen !== this.connectionGeneration) {
        return;
      }
      if (typeof msg.data !== "string") {
        return;
      }
      try {
        const event = JSON.parse(msg.data) as DaemonEvent;
        if (event && typeof event.type === "string") {
          this.callbacks.onEvent(event);
        }
      } catch {
        // Ignore malformed frames rather than crashing the UI stream.
      }
    };

    ws.onerror = () => {
      if (this.closed || gen !== this.connectionGeneration) {
        return;
      }
      // Browser fires onclose immediately after onerror; reconnect happens there.
    };

    ws.onclose = () => {
      if (gen !== this.connectionGeneration) {
        return;
      }
      this.socket = null;
      if (this.closed) {
        return;
      }
      this.callbacks.onStateChange("disconnected");
      this.scheduleReconnect();
    };
  }

  private scheduleReconnect(): void {
    if (this.closed || this.reconnectTimer !== null) {
      return;
    }
    const delayMs = Math.min(5000, 600 * Math.pow(1.6, this.reconnectAttempt));
    this.reconnectAttempt += 1;
    this.reconnectTimer = window.setTimeout(() => {
      this.reconnectTimer = null;
      this.openSocket();
    }, delayMs);
  }
}
