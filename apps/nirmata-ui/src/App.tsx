import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  DEFAULT_DAEMON_URL,
  DaemonApiClient,
  DaemonWsClient,
  normalizeBaseUrl,
  setDaemonToken,
} from "./api";
import { TokenDeltaBatcher } from "./tokenBatcher";
import { CenterChat } from "./components/CenterChat";
import { LeftRoster } from "./components/LeftRoster";
import { RightWorkbench } from "./components/RightWorkbench";
import { TeamRoom } from "./components/TeamRoom";
import { TopBar } from "./components/TopBar";
import { BotAvatarModal } from "./components/BotAvatarModal";
import { CreateAgentDrawer } from "./components/CreateAgentDrawer";
import { ModelRoutingDrawer } from "./components/ModelRoutingDrawer";
import { McpDrawer } from "./components/McpDrawer";
import type {
  BotMcpResponse,
  BotMemoryResponse,
  BotSchedule,
  BotSessionResponse,
  BotSnapshotsResponse,
  BotSummary,
  BotTapeResponse,
  ConnectionState,
  CreateBotRequest,
  CreateScheduleRequest,
  CreateSnapshotResponse,
  DaemonEvent,
  DeleteScheduleResponse,
  HandoffRequest,
  HarvestedEvalResponse,
  HealthResponse,
  MemoryKind,
  MemorySearchResponse,
  MorningReport,
  PinMcpToolResponse,
  ProviderKeyResponse,
  ProviderKind,
  ProvidersStatusResponse,
  RollbackSnapshotResponse,
  TeamRoomMessage,
  UpdateBotModelRequest,
  UpdateBotModelResponse,
} from "./types";

const STORAGE_URL_KEY = "nirmata.daemonUrl";

function loadInitialUrl(): string {
  try {
    const saved = window.localStorage.getItem(STORAGE_URL_KEY);
    if (saved && saved.trim()) {
      return normalizeBaseUrl(saved);
    }
  } catch {
    // Ignore storage unavailability.
  }
  return DEFAULT_DAEMON_URL;
}

export function App() {
  const [daemonUrl, setDaemonUrl] = useState<string>(loadInitialUrl);
  const [authRevision, setAuthRevision] = useState(0);
  const [connectionState, setConnectionState] =
    useState<ConnectionState>("disconnected");
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [bots, setBots] = useState<BotSummary[]>([]);
  const [selectedBotId, setSelectedBotId] = useState<string | null>(null);
  const [sessions, setSessions] = useState<Record<string, BotSessionResponse>>({});
  const [tapes, setTapes] = useState<Record<string, BotTapeResponse>>({});
  const [tapeLoading, setTapeLoading] = useState(false);
  const [tapeError, setTapeError] = useState<string | null>(null);
  const [memories, setMemories] = useState<Record<string, BotMemoryResponse>>(
    {},
  );
  const [memoryLoading, setMemoryLoading] = useState(false);
  const [memoryError, setMemoryError] = useState<string | null>(null);
  const [snapshots, setSnapshots] = useState<
    Record<string, BotSnapshotsResponse>
  >({});
  const [snapshotsLoading, setSnapshotsLoading] = useState(false);
  const [snapshotsError, setSnapshotsError] = useState<string | null>(null);

  const [sending, setSending] = useState(false);
  const [streamingReplies, setStreamingReplies] = useState<
    Record<string, string>
  >({});
  const [resolvingToken, setResolvingToken] = useState<string | null>(null);
  const [togglingSkillKey, setTogglingSkillKey] = useState<string | null>(null);
  const [killingBotId, setKillingBotId] = useState<string | null>(null);
  const [resettingBotId, setResettingBotId] = useState<string | null>(null);
  const [clearingTaintBotId, setClearingTaintBotId] = useState<string | null>(
    null,
  );
  const [killingAll, setKillingAll] = useState(false);
  const [revivingAll, setRevivingAll] = useState(false);
  const [exportingDiagnostics, setExportingDiagnostics] = useState(false);
  const [runningOvernight, setRunningOvernight] = useState(false);
  const [dispatchingHandoff, setDispatchingHandoff] = useState(false);
  const [morningReport, setMorningReport] = useState<MorningReport | null>(null);
  const [handoffResult, setHandoffResult] = useState<HandoffRequest | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [createDrawerOpen, setCreateDrawerOpen] = useState(false);
  const [modelDrawerOpen, setModelDrawerOpen] = useState(false);
  const [mcpDrawerOpen, setMcpDrawerOpen] = useState(false);
  const [avatarEditBotId, setAvatarEditBotId] = useState<string | null>(null);
  const [teamRoomOpen, setTeamRoomOpen] = useState(false);
  const [teamMessages, setTeamMessages] = useState<TeamRoomMessage[]>([]);
  const [teamSending, setTeamSending] = useState(false);
  const [composerDraft, setComposerDraft] = useState<{
    text: string;
    seq: number;
  } | null>(null);

  const selectedBotIdRef = useRef<string | null>(selectedBotId);
  selectedBotIdRef.current = selectedBotId;

  const refreshInFlightRef = useRef<Promise<void> | null>(null);
  const hasBootstrappedRef = useRef(false);
  const tokenBatcherRef = useRef<TokenDeltaBatcher | null>(null);
  if (tokenBatcherRef.current === null) {
    tokenBatcherRef.current = new TokenDeltaBatcher((batch) => {
      setStreamingReplies((prev) => {
        const next = { ...prev };
        for (const [botId, chunk] of Object.entries(batch)) {
          next[botId] = (next[botId] ?? "") + chunk;
        }
        return next;
      });
    }, 50);
  }
  useEffect(() => {
    const batcher = tokenBatcherRef.current;
    return () => {
      batcher?.clearAll();
    };
  }, []);

  const api = useMemo(() => new DaemonApiClient(daemonUrl), [daemonUrl]);

  const fetchSession = useCallback(
    async (botId: string) => {
      try {
        const session = await api.getSession(botId);
        setSessions((prev) => ({ ...prev, [botId]: session }));
      } catch (err) {
        setErrorMessage(
          `Failed to load session for ${botId}: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    },
    [api],
  );

  const fetchTape = useCallback(
    async (botId: string) => {
      setTapeLoading(true);
      setTapeError(null);
      try {
        const tape = await api.getTape(botId);
        setTapes((prev) => ({ ...prev, [botId]: tape }));
      } catch (err) {
        setTapeError(
          `Failed to verify tape for ${botId}: ${err instanceof Error ? err.message : String(err)}`,
        );
      } finally {
        setTapeLoading(false);
      }
    },
    [api],
  );

  const fetchMemory = useCallback(
    async (botId: string) => {
      setMemoryLoading(true);
      setMemoryError(null);
      try {
        const memory = await api.getBotMemory(botId);
        setMemories((prev) => ({ ...prev, [botId]: memory }));
      } catch (err) {
        setMemoryError(
          `Failed to load memory for ${botId}: ${err instanceof Error ? err.message : String(err)}`,
        );
      } finally {
        setMemoryLoading(false);
      }
    },
    [api],
  );

  const fetchSnapshots = useCallback(
    async (botId: string) => {
      setSnapshotsLoading(true);
      setSnapshotsError(null);
      try {
        const res = await api.getBotSnapshots(botId);
        setSnapshots((prev) => ({ ...prev, [botId]: res }));
      } catch (err) {
        setSnapshotsError(
          `Failed to load snapshots for ${botId}: ${err instanceof Error ? err.message : String(err)}`,
        );
      } finally {
        setSnapshotsLoading(false);
      }
    },
    [api],
  );

  const refreshAll = useCallback(async () => {
    if (refreshInFlightRef.current) {
      return refreshInFlightRef.current;
    }

    const work = (async () => {
      try {
        const [h, botList, teamRes] = await Promise.all([
          api.getHealth(),
          api.listBots(),
          api.getTeamSession().catch(() => ({ messages: [] as TeamRoomMessage[] })),
        ]);
        setHealth(h);
        setTeamMessages(teamRes.messages);
        setBots(botList);
        setErrorMessage(null);

        const currentSelected = selectedBotIdRef.current;
        const nextSelected =
          currentSelected && botList.some((b) => b.id === currentSelected)
            ? currentSelected
            : botList[0]?.id ?? null;

        if (nextSelected !== currentSelected) {
          setSelectedBotId(nextSelected);
        } else if (nextSelected) {
          await Promise.all([
            fetchSession(nextSelected),
            fetchTape(nextSelected),
            fetchMemory(nextSelected),
            fetchSnapshots(nextSelected),
          ]);
        }
      } catch (err) {
        setHealth(null);
        setErrorMessage(
          `Unable to reach daemon at ${daemonUrl}: ${err instanceof Error ? err.message : String(err)}`,
        );
      } finally {
        refreshInFlightRef.current = null;
      }
    })();

    refreshInFlightRef.current = work;
    return work;
  }, [api, daemonUrl, fetchSession, fetchTape, fetchMemory, fetchSnapshots]);

  const handleDaemonEvent = useCallback(
    (event: DaemonEvent) => {
      switch (event.type) {
        case "bot_status_changed": {
          setBots((prev) =>
            prev.map((b) =>
              b.id === event.bot_id ? { ...b, status: event.status } : b,
            ),
          );
          setSessions((prev) => {
            const existing = prev[event.bot_id];
            if (!existing) return prev;
            return {
              ...prev,
              [event.bot_id]: { ...existing, status: event.status },
            };
          });
          break;
        }
        case "approval_mode_changed": {
          setBots((prev) =>
            prev.map((b) =>
              b.id === event.bot_id
                ? { ...b, approval_mode: event.approval_mode }
                : b,
            ),
          );
          setSessions((prev) => {
            const existing = prev[event.bot_id];
            if (!existing) return prev;
            return {
              ...prev,
              [event.bot_id]: {
                ...existing,
                approval_mode: event.approval_mode,
              },
            };
          });
          break;
        }
        case "chat_message_added": {
          tokenBatcherRef.current?.clearBot(event.bot_id);
          setStreamingReplies((prev) => {
            if (!(event.bot_id in prev)) return prev;
            const next = { ...prev };
            delete next[event.bot_id];
            return next;
          });
          setSessions((prev) => {
            const existing = prev[event.bot_id];
            if (!existing) return prev;
            return {
              ...prev,
              [event.bot_id]: {
                ...existing,
                messages: [...existing.messages, event.message],
              },
            };
          });
          break;
        }
        case "token_delta": {
          if (event.done) {
            tokenBatcherRef.current?.clearBot(event.bot_id);
            setStreamingReplies((prev) => {
              if (!(event.bot_id in prev)) return prev;
              const next = { ...prev };
              delete next[event.bot_id];
              return next;
            });
          } else if (event.delta) {
            tokenBatcherRef.current?.push(event.bot_id, event.delta);
          }
          break;
        }
        case "tool_card_updated": {
          setSessions((prev) => {
            const existing = prev[event.bot_id];
            if (!existing) return prev;
            const idx = existing.tool_cards.findIndex(
              (c) => c.id === event.card.id,
            );
            const nextCards =
              idx >= 0
                ? existing.tool_cards.map((c, i) =>
                    i === idx ? event.card : c,
                  )
                : [...existing.tool_cards, event.card];
            return {
              ...prev,
              [event.bot_id]: { ...existing, tool_cards: nextCards },
            };
          });
          break;
        }
        case "approval_requested": {
          const { approval } = event;
          setSessions((prev) => {
            const existing = prev[approval.bot_id];
            if (!existing) return prev;
            const exists = existing.pending_approvals.some(
              (p) => p.token_id === approval.token_id,
            );
            const nextApprovals = exists
              ? existing.pending_approvals.map((p) =>
                  p.token_id === approval.token_id ? approval : p,
                )
              : [...existing.pending_approvals, approval];
            return {
              ...prev,
              [approval.bot_id]: {
                ...existing,
                status: "waiting_approval",
                pending_approvals: nextApprovals,
              },
            };
          });
          break;
        }
        case "approval_resolved": {
          setSessions((prev) => {
            const existing = prev[event.bot_id];
            if (!existing) return prev;
            return {
              ...prev,
              [event.bot_id]: {
                ...existing,
                pending_approvals: existing.pending_approvals.filter(
                  (p) => p.token_id !== event.token_id,
                ),
              },
            };
          });
          break;
        }
        case "workbench_updated": {
          setSessions((prev) => {
            const existing = prev[event.bot_id];
            if (!existing) return prev;
            return {
              ...prev,
              [event.bot_id]: {
                ...existing,
                workbench: event.workbench,
              },
            };
          });
          break;
        }
        case "kill_switch_triggered": {
          if (event.bot_id === null) {
            tokenBatcherRef.current?.clearAll();
            setStreamingReplies({});
            setHealth((prev) => (prev ? { ...prev, global_killed: true } : prev));
            setBots((prev) => prev.map((b) => ({ ...b, status: "killed" })));
            setSessions((prev) => {
              const next: Record<string, BotSessionResponse> = {};
              for (const [id, sess] of Object.entries(prev)) {
                next[id] = {
                  ...sess,
                  status: "killed",
                  pending_approvals: [],
                };
              }
              return next;
            });
          } else {
            const targetId = event.bot_id;
            tokenBatcherRef.current?.clearBot(targetId);
            setStreamingReplies((prev) => {
              if (!(targetId in prev)) return prev;
              const next = { ...prev };
              delete next[targetId];
              return next;
            });
            setBots((prev) =>
              prev.map((b) =>
                b.id === targetId ? { ...b, status: "killed" } : b,
              ),
            );
            setSessions((prev) => {
              const existing = prev[targetId];
              if (!existing) return prev;
              return {
                ...prev,
                [targetId]: {
                  ...existing,
                  status: "killed",
                  pending_approvals: [],
                },
              };
            });
          }
          break;
        }
        case "handoff_completed": {
          setHandoffResult(event.handoff);
          void refreshAll();
          break;
        }
        case "bots_updated": {
          void api
            .listBots()
            .then((botList) => {
              setBots(botList);
            })
            .catch(() => {
              // Ignore transient list errors; reconnect/refresh handles recovery.
            });
          break;
        }
        case "taint_state_changed": {
          setBots((prev) =>
            prev.map((b) =>
              b.id === event.bot_id
                ? { ...b, taint_state: event.taint_state }
                : b,
            ),
          );
          setSessions((prev) => {
            const existing = prev[event.bot_id];
            if (!existing) return prev;
            return {
              ...prev,
              [event.bot_id]: {
                ...existing,
                taint_state: event.taint_state,
              },
            };
          });
          break;
        }
        case "team_message_added": {
          setTeamMessages((prev) =>
            prev.some((m) => m.id === event.message.id)
              ? prev
              : [...prev, event.message],
          );
          break;
        }
        case "team_room_reset": {
          setTeamMessages([]);
          break;
        }
      }
    },
    [api, refreshAll],
  );

  // Connect WebSocket and bootstrap state whenever daemonUrl changes.
  useEffect(() => {
    let wasDisconnected = false;
    hasBootstrappedRef.current = true;
    void refreshAll();

    const ws = new DaemonWsClient(daemonUrl, {
      onEvent: handleDaemonEvent,
      onStateChange: (state) => {
        setConnectionState(state);
        if (state === "disconnected") {
          wasDisconnected = true;
        } else if (state === "connected" && wasDisconnected) {
          wasDisconnected = false;
          void refreshAll();
        }
      },
    });
    ws.connect();

    return () => {
      ws.close();
    };
  }, [daemonUrl, authRevision, handleDaemonEvent, refreshAll]);

  // Load session, audit tape, memory & snapshots whenever user switches selected bot.
  useEffect(() => {
    if (selectedBotId) {
      void fetchSession(selectedBotId);
      void fetchTape(selectedBotId);
      void fetchMemory(selectedBotId);
      void fetchSnapshots(selectedBotId);
    }
  }, [selectedBotId, fetchSession, fetchTape, fetchMemory, fetchSnapshots]);

  const handleChangeDaemonUrl = (rawUrl: string, rawToken?: string) => {
    const normalized = normalizeBaseUrl(rawUrl);
    setDaemonUrl(normalized);
    try {
      window.localStorage.setItem(STORAGE_URL_KEY, normalized);
    } catch {
      // Ignore storage write errors.
    }
    if (rawToken !== undefined) {
      setDaemonToken(rawToken);
      setAuthRevision((r) => r + 1);
    }
  };

  const handleToggleSkill = async (
    botId: string,
    skill: string,
    nextEnabled: boolean,
  ) => {
    const key = `${botId}:${skill}`;
    setTogglingSkillKey(key);
    try {
      const res = await api.toggleSkill(botId, skill, nextEnabled);
      setBots((prev) =>
        prev.map((b) =>
          b.id === botId
            ? { ...b, skills: { ...b.skills, [res.skill]: res.enabled } }
            : b,
        ),
      );
      setSessions((prev) => {
        const existing = prev[botId];
        if (!existing) return prev;
        return {
          ...prev,
          [botId]: {
            ...existing,
            skills: { ...existing.skills, [res.skill]: res.enabled },
          },
        };
      });
    } catch (err) {
      setErrorMessage(
        `Failed to toggle skill ${skill}: ${err instanceof Error ? err.message : String(err)}`,
      );
    } finally {
      setTogglingSkillKey(null);
    }
  };

  const handleSendMessage = async (message: string) => {
    if (!selectedBotId) return;
    setSending(true);
    setErrorMessage(null);
    try {
      await api.sendChat(selectedBotId, message);
      await Promise.all([
        fetchSession(selectedBotId),
        fetchTape(selectedBotId),
        fetchMemory(selectedBotId),
        fetchSnapshots(selectedBotId),
        api.listBots().then(setBots),
      ]);
    } catch (err) {
      setErrorMessage(
        `Chat turn failed: ${err instanceof Error ? err.message : String(err)}`,
      );
      await Promise.all([
        fetchSession(selectedBotId),
        fetchTape(selectedBotId),
        fetchMemory(selectedBotId),
        fetchSnapshots(selectedBotId),
      ]);
    } finally {
      setSending(false);
    }
  };

  const handleApprove = async (tokenId: string, remember?: "allow") => {
    setResolvingToken(tokenId);
    setErrorMessage(null);
    try {
      await api.approveToken(tokenId, remember);
      if (selectedBotId) {
        await Promise.all([
          fetchSession(selectedBotId),
          fetchTape(selectedBotId),
          fetchMemory(selectedBotId),
          fetchSnapshots(selectedBotId),
        ]);
      }
      const updatedBots = await api.listBots();
      setBots(updatedBots);
    } catch (err) {
      setErrorMessage(
        `Approval failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    } finally {
      setResolvingToken(null);
    }
  };

  const handleDeny = async (tokenId: string, remember?: "block") => {
    setResolvingToken(tokenId);
    setErrorMessage(null);
    try {
      await api.denyToken(tokenId, remember);
      if (selectedBotId) {
        await Promise.all([fetchSession(selectedBotId), fetchTape(selectedBotId)]);
      }
      const updatedBots = await api.listBots();
      setBots(updatedBots);
    } catch (err) {
      setErrorMessage(
        `Denial failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    } finally {
      setResolvingToken(null);
    }
  };

  const handleKillBot = async (botId: string) => {
    setKillingBotId(botId);
    setErrorMessage(null);
    try {
      await api.killBot(botId, "operator triggered per-bot kill switch in GUI");
      await refreshAll();
    } catch (err) {
      setErrorMessage(
        `Failed to kill bot ${botId}: ${err instanceof Error ? err.message : String(err)}`,
      );
    } finally {
      setKillingBotId(null);
    }
  };

  const handleResetBot = async (botId: string) => {
    setResettingBotId(botId);
    setErrorMessage(null);
    try {
      await api.resetBot(botId);
      setMorningReport((prev) => (prev?.bot_id === botId ? null : prev));
      await refreshAll();
    } catch (err) {
      setErrorMessage(
        `Failed to reset bot ${botId}: ${err instanceof Error ? err.message : String(err)}`,
      );
    } finally {
      setResettingBotId(null);
    }
  };

  const handleSetApprovalMode = async (
    botId: string,
    mode: import("./types").ApprovalMode,
  ) => {
    setErrorMessage(null);
    try {
      const res = await api.setApprovalMode(botId, mode);
      setBots((prev) =>
        prev.map((b) =>
          b.id === botId ? { ...b, approval_mode: res.approval_mode } : b,
        ),
      );
      setSessions((prev) => {
        const existing = prev[botId];
        if (!existing) return prev;
        return {
          ...prev,
          [botId]: {
            ...existing,
            approval_mode: res.approval_mode,
          },
        };
      });
    } catch (err) {
      setErrorMessage(
        `Failed to update approval mode for ${botId}: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  };

  const handleClearTaint = async (botId: string) => {
    setClearingTaintBotId(botId);
    setErrorMessage(null);
    try {
      const res = await api.clearBotTaint(botId);
      setBots((prev) =>
        prev.map((b) =>
          b.id === botId ? { ...b, taint_state: res.taint_state } : b,
        ),
      );
      setSessions((prev) => {
        const existing = prev[botId];
        if (!existing) return prev;
        return {
          ...prev,
          [botId]: {
            ...existing,
            taint_state: res.taint_state,
          },
        };
      });
      if (selectedBotIdRef.current === botId) {
        void fetchTape(botId);
      }
    } catch (err) {
      setErrorMessage(
        `Failed to clear taint for ${botId}: ${err instanceof Error ? err.message : String(err)}`,
      );
    } finally {
      setClearingTaintBotId(null);
    }
  };

  const handleKillAll = async () => {
    setKillingAll(true);
    setErrorMessage(null);
    try {
      await api.killAll("operator triggered global kill switch in GUI");
      await refreshAll();
    } catch (err) {
      setErrorMessage(
        `Global kill switch failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    } finally {
      setKillingAll(false);
    }
  };

  const handleReviveAll = async () => {
    setRevivingAll(true);
    setErrorMessage(null);
    try {
      await api.resetAll();
      setMorningReport(null);
      await refreshAll();
    } catch (err) {
      setErrorMessage(
        `Revive all failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    } finally {
      setRevivingAll(false);
    }
  };

  const handleRunOvernight = async (botId: string, tasks: string[]) => {
    setRunningOvernight(true);
    setErrorMessage(null);
    try {
      const report = await api.runOvernight(botId, tasks);
      setMorningReport(report);
      await Promise.all([
        fetchSession(botId),
        fetchTape(botId),
        fetchMemory(botId),
        fetchSnapshots(botId),
        api.listBots().then(setBots),
      ]);
    } catch (err) {
      setErrorMessage(
        `Overnight run failed: ${err instanceof Error ? err.message : String(err)}`,
      );
      await Promise.all([
        fetchSession(botId),
        fetchTape(botId),
        fetchMemory(botId),
        fetchSnapshots(botId),
      ]);
    } finally {
      setRunningOvernight(false);
    }
  };

  const handleDispatchHandoff = async (req: HandoffRequest) => {
    setDispatchingHandoff(true);
    setErrorMessage(null);
    try {
      const completed = await api.dispatchHandoff(req);
      setHandoffResult(completed);
      await refreshAll();
    } catch (err) {
      setErrorMessage(
        `Handoff failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    } finally {
      setDispatchingHandoff(false);
    }
  };

  const handleCreateBot = async (req: CreateBotRequest): Promise<BotSummary> => {
    const created = await api.createBot(req);
    const updatedBots = await api.listBots();
    setBots(updatedBots);
    setSelectedBotId(created.id);
    setCreateDrawerOpen(false);
    return created;
  };

  const handleDraftWithLoom = () => {
    setCreateDrawerOpen(false);
    if (bots.some((b) => b.id === "loom")) {
      setSelectedBotId("loom");
    }
    setComposerDraft((prev) => ({
      text: "Help me design a new Nirmata agent. Ask me about its goal, then propose a minimal bot.toml (id, role, permission profile, enabled tools, named-host network allowlist) and SOUL.md instructions.",
      seq: (prev?.seq ?? 0) + 1,
    }));
  };

  const handleListSchedules = useCallback(
    (botId: string): Promise<BotSchedule[]> => api.listSchedules(botId),
    [api],
  );

  const handleCreateSchedule = useCallback(
    (req: CreateScheduleRequest): Promise<BotSchedule> =>
      api.createSchedule(req),
    [api],
  );

  const handleToggleSchedule = useCallback(
    (id: string, enabled?: boolean): Promise<BotSchedule> =>
      api.toggleSchedule(id, enabled),
    [api],
  );

  const handleResetSchedule = useCallback(
    (id: string): Promise<BotSchedule> => api.resetSchedule(id),
    [api],
  );

  const handleDeleteSchedule = useCallback(
    (id: string): Promise<DeleteScheduleResponse> => api.deleteSchedule(id),
    [api],
  );

  const handleSearchMemory = useCallback(
    (
      botId: string,
      query: string,
      kind?: MemoryKind,
      limit?: number,
    ): Promise<MemorySearchResponse> =>
      api.searchBotMemory(botId, query, kind, limit),
    [api],
  );

  const handlePromoteMemory = useCallback(
    async (botId: string, entryId: string): Promise<void> => {
      await api.promoteBotMemory(botId, entryId);
      await Promise.all([fetchMemory(botId), fetchTape(botId)]);
    },
    [api, fetchMemory, fetchTape],
  );

  const handleDeleteMemory = useCallback(
    async (botId: string, entryId: string): Promise<void> => {
      await api.deleteBotMemory(botId, entryId);
      await Promise.all([fetchMemory(botId), fetchTape(botId)]);
    },
    [api, fetchMemory, fetchTape],
  );

  const handleCreateSnapshot = useCallback(
    async (botId: string): Promise<CreateSnapshotResponse> => {
      const res = await api.createBotSnapshot(botId);
      await Promise.all([fetchSnapshots(botId), fetchTape(botId)]);
      return res;
    },
    [api, fetchSnapshots, fetchTape],
  );

  const handleRollbackSnapshot = useCallback(
    async (
      botId: string,
      snapshotId: string,
    ): Promise<RollbackSnapshotResponse> => {
      const res = await api.rollbackBotSnapshot(botId, snapshotId);
      await Promise.all([
        fetchSnapshots(botId),
        fetchSession(botId),
        fetchTape(botId),
      ]);
      return res;
    },
    [api, fetchSnapshots, fetchSession, fetchTape],
  );

  const handleExportTapeEval = useCallback(
    async (botId: string, seq: number): Promise<HarvestedEvalResponse> => {
      const res = await api.exportTapeEval(botId, seq);
      await fetchTape(botId);
      return res;
    },
    [api, fetchTape],
  );

  const handleGetOnboardingModels = useCallback(
    () => api.getOnboardingModels(),
    [api],
  );

  const handlePullModel = useCallback(
    (model: string) => api.pullModel(model),
    [api],
  );

  const handleGetProvidersStatus = useCallback(
    (): Promise<ProvidersStatusResponse> => api.getProvidersStatus(),
    [api],
  );

  const handleSetProviderKey = useCallback(
    (provider: ProviderKind, apiKey: string): Promise<ProviderKeyResponse> =>
      api.setProviderKey(provider, apiKey),
    [api],
  );

  const handleDeleteProviderKey = useCallback(
    (provider: ProviderKind): Promise<ProviderKeyResponse> =>
      api.deleteProviderKey(provider),
    [api],
  );

  const handleUpdateBotModel = useCallback(
    async (
      botId: string,
      payload: UpdateBotModelRequest,
    ): Promise<UpdateBotModelResponse> => {
      const res = await api.updateBotModel(botId, payload);
      const updatedBots = await api.listBots();
      setBots(updatedBots);
      return res;
    },
    [api],
  );

  const handleSaveBotAvatar = useCallback(
    async (
      botId: string,
      pngBase64: string,
      recipe: import("./types").BotAvatarRecipe | null,
    ): Promise<void> => {
      await api.updateBotAvatar(botId, { png_base64: pngBase64, recipe });
      const updatedBots = await api.listBots();
      setBots(updatedBots);
    },
    [api],
  );

  const handleRemoveBotAvatar = useCallback(
    async (botId: string): Promise<void> => {
      await api.deleteBotAvatar(botId);
      const updatedBots = await api.listBots();
      setBots(updatedBots);
    },
    [api],
  );

  const handleGetBotMcp = useCallback(
    (botId: string, discover?: boolean): Promise<BotMcpResponse> =>
      api.getBotMcp(botId, discover),
    [api],
  );

  const handlePinBotMcpTool = useCallback(
    async (
      botId: string,
      server: string,
      toolName: string,
      schemaHash: string,
    ): Promise<PinMcpToolResponse> => {
      const res = await api.pinBotMcpTool(botId, server, toolName, schemaHash);
      await fetchTape(botId);
      return res;
    },
    [api, fetchTape],
  );

  const activeBot = bots.find((b) => b.id === selectedBotId) ?? null;
  const avatarEditBot = avatarEditBotId
    ? bots.find((b) => b.id === avatarEditBotId) ?? null
    : null;
  const activeSession = selectedBotId ? sessions[selectedBotId] ?? null : null;
  const activeTape = selectedBotId ? tapes[selectedBotId] ?? null : null;
  const activeMemory = selectedBotId ? memories[selectedBotId] ?? null : null;
  const activeSnapshots = selectedBotId
    ? snapshots[selectedBotId] ?? null
    : null;

  const handleExportDiagnostics = useCallback(async () => {
    if (exportingDiagnostics) return;
    setExportingDiagnostics(true);
    try {
      const bundle = await api.exportDiagnostics();
      const json = JSON.stringify(bundle, null, 2);
      const blob = new Blob([json], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const ts = new Date().toISOString().replace(/[:.]/g, "-");
      const a = document.createElement("a");
      a.href = url;
      a.download = `nirmata-diagnostics-${ts}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setErrorMessage(
        err instanceof Error ? err.message : "Failed to export diagnostics",
      );
    } finally {
      setExportingDiagnostics(false);
    }
  }, [api, exportingDiagnostics]);

  return (
    <div className="app-shell">
      <TopBar
        daemonUrl={daemonUrl}
        onChangeDaemonUrl={handleChangeDaemonUrl}
        connectionState={connectionState}
        health={health}
        activeBot={activeBot}
        teamRoomOpen={teamRoomOpen}
        botCount={bots.length}
        tokensPerSec={activeSession?.workbench.tokens_per_sec ?? 0}
        modelDrawerOpen={modelDrawerOpen}
        onToggleModelDrawer={() => {
          setModelDrawerOpen((prev) => {
            const next = !prev;
            if (next) {
              setCreateDrawerOpen(false);
              setMcpDrawerOpen(false);
            }
            return next;
          });
        }}
        mcpDrawerOpen={mcpDrawerOpen}
        onToggleMcpDrawer={() => {
          setMcpDrawerOpen((prev) => {
            const next = !prev;
            if (next) {
              setCreateDrawerOpen(false);
              setModelDrawerOpen(false);
            }
            return next;
          });
        }}
        exportingDiagnostics={exportingDiagnostics}
        onExportDiagnostics={handleExportDiagnostics}
        killingAll={killingAll}
        revivingAll={revivingAll}
        onKillAll={handleKillAll}
        onReviveAll={handleReviveAll}
      />

      <div className="workspace-grid">
        <LeftRoster
          bots={bots}
          selectedBotId={selectedBotId}
          teamRoomOpen={teamRoomOpen}
          onSelectTeamRoom={() => setTeamRoomOpen(true)}
          workbench={activeSession?.workbench ?? null}
          createDrawerOpen={createDrawerOpen}
          daemonUrl={daemonUrl}
          onSelectBot={(id) => {
            setTeamRoomOpen(false);
            setSelectedBotId(id);
          }}
          onEditBotAvatar={(bot) => setAvatarEditBotId(bot.id)}
          onToggleCreateDrawer={() => {
            setCreateDrawerOpen((prev) => {
              const next = !prev;
              if (next) {
                setModelDrawerOpen(false);
                setMcpDrawerOpen(false);
              }
              return next;
            });
          }}
          onKillBot={handleKillBot}
          onReviveBot={handleResetBot}
          onToggleSkill={handleToggleSkill}
          togglingSkillKey={togglingSkillKey}
          killingBotId={killingBotId}
          resettingBotId={resettingBotId}
        />

        {teamRoomOpen ? (
          <TeamRoom
            bots={bots}
            messages={teamMessages}
            sending={teamSending}
            errorMessage={errorMessage}
            daemonUrl={daemonUrl}
            onDismissError={() => setErrorMessage(null)}
            drawers={
              <>
                {createDrawerOpen && (
                  <CreateAgentDrawer
                    hasLoom={bots.some((b) => b.id === "loom")}
                    onCreateBot={handleCreateBot}
                    onDraftWithLoom={handleDraftWithLoom}
                    onClose={() => setCreateDrawerOpen(false)}
                  />
                )}
                {modelDrawerOpen && (
                  <ModelRoutingDrawer
                    activeBot={activeBot}
                    onGetOnboardingModels={handleGetOnboardingModels}
                    onPullModel={handlePullModel}
                    onGetProvidersStatus={handleGetProvidersStatus}
                    onSetProviderKey={handleSetProviderKey}
                    onDeleteProviderKey={handleDeleteProviderKey}
                    onUpdateBotModel={handleUpdateBotModel}
                    onClose={() => setModelDrawerOpen(false)}
                  />
                )}
                {mcpDrawerOpen && (
                  <McpDrawer
                    activeBot={activeBot}
                    onGetBotMcp={handleGetBotMcp}
                    onPinBotMcpTool={handlePinBotMcpTool}
                    onClose={() => setMcpDrawerOpen(false)}
                  />
                )}
              </>
            }
            onOpenBot={(botId) => {
              setTeamRoomOpen(false);
              setSelectedBotId(botId);
            }}
            onReset={() => {
              void api
                .resetTeamRoom()
                .then(() => setTeamMessages([]))
                .catch((err) =>
                  setErrorMessage(
                    `Failed to reset Team Room: ${err instanceof Error ? err.message : String(err)}`,
                  ),
                );
            }}
            onSendMessage={(message) => {
              setTeamSending(true);
              setErrorMessage(null);
              void api
                .sendTeamChat(message)
                .then((res) => {
                  setTeamMessages((prev) => {
                    const seen = new Set(prev.map((m) => m.id));
                    const next = [...prev];
                    for (const msg of res.messages) {
                      if (!seen.has(msg.id)) {
                        next.push(msg);
                      }
                    }
                    return next;
                  });
                })
                .catch((err) =>
                  setErrorMessage(
                    `Team Room error: ${err instanceof Error ? err.message : String(err)}`,
                  ),
                )
                .finally(() => setTeamSending(false));
            }}
          />
        ) : (
        <CenterChat
          bot={activeBot}
          bots={bots}
          session={activeSession}
          createDrawerOpen={createDrawerOpen}
          modelDrawerOpen={modelDrawerOpen}
          mcpDrawerOpen={mcpDrawerOpen}
          composerDraft={composerDraft}
          streamingReply={
            selectedBotId ? (streamingReplies[selectedBotId] ?? "") : ""
          }
          sending={sending}
          resolvingToken={resolvingToken}
          resettingBotId={resettingBotId}
          clearingTaintBotId={clearingTaintBotId}
          runningOvernight={runningOvernight}
          dispatchingHandoff={dispatchingHandoff}
          morningReport={morningReport}
          handoffResult={handoffResult}
          errorMessage={errorMessage}
          daemonUrl={daemonUrl}
          onEditBotAvatar={(bot) => setAvatarEditBotId(bot.id)}
          onCloseCreateDrawer={() => setCreateDrawerOpen(false)}
          onCloseModelDrawer={() => setModelDrawerOpen(false)}
          onCloseMcpDrawer={() => setMcpDrawerOpen(false)}
          onCreateBot={handleCreateBot}
          onDraftWithLoom={handleDraftWithLoom}
          onGetOnboardingModels={handleGetOnboardingModels}
          onPullModel={handlePullModel}
          onGetProvidersStatus={handleGetProvidersStatus}
          onSetProviderKey={handleSetProviderKey}
          onDeleteProviderKey={handleDeleteProviderKey}
          onUpdateBotModel={handleUpdateBotModel}
          onGetBotMcp={handleGetBotMcp}
          onPinBotMcpTool={handlePinBotMcpTool}
          onListSchedules={handleListSchedules}
          onCreateSchedule={handleCreateSchedule}
          onToggleSchedule={handleToggleSchedule}
          onResetSchedule={handleResetSchedule}
          onDeleteSchedule={handleDeleteSchedule}
          onGetBotRules={(botId) => api.getBotRules(botId)}
          onDeleteBotRule={(botId, kind, rule) =>
            api.deleteBotRule(botId, kind, rule)
          }
          onDismissError={() => setErrorMessage(null)}
          onDismissMorningReport={() => setMorningReport(null)}
          onDismissHandoffResult={() => setHandoffResult(null)}
          onSendMessage={handleSendMessage}
          onApprove={handleApprove}
          onDeny={handleDeny}
          onResetBot={handleResetBot}
          onClearTaint={handleClearTaint}
          onSetApprovalMode={handleSetApprovalMode}
          onRunOvernight={handleRunOvernight}
          onDispatchHandoff={handleDispatchHandoff}
        />
        )}

        <RightWorkbench
          botId={selectedBotId}
          workbench={activeSession?.workbench ?? null}
          tape={activeTape}
          tapeLoading={tapeLoading}
          tapeError={tapeError}
          memory={activeMemory}
          memoryLoading={memoryLoading}
          memoryError={memoryError}
          snapshots={activeSnapshots}
          snapshotsLoading={snapshotsLoading}
          snapshotsError={snapshotsError}
          onRefreshTape={() => {
            if (selectedBotId) {
              void fetchTape(selectedBotId);
            }
          }}
          onRefreshMemory={() => {
            if (selectedBotId) {
              void fetchMemory(selectedBotId);
            }
          }}
          onRefreshSnapshots={() => {
            if (selectedBotId) {
              void fetchSnapshots(selectedBotId);
            }
          }}
          onSearchMemory={handleSearchMemory}
          onPromoteMemory={handlePromoteMemory}
          onDeleteMemory={handleDeleteMemory}
          onCreateSnapshot={handleCreateSnapshot}
          onRollbackSnapshot={handleRollbackSnapshot}
          onExportTapeEval={handleExportTapeEval}
          onListPages={(botId) => api.getBotPages(botId)}
          onGetPageContent={(botId, path) => api.getBotPageContent(botId, path)}
          onAskAboutPage={(path) => {
            setTeamRoomOpen(false);
            setComposerDraft((prev) => ({
              text: `Please review '${path}' in your workspace and summarize its key points.`,
              seq: (prev?.seq ?? 0) + 1,
            }));
          }}
        />
      </div>

      {avatarEditBot && (
        <BotAvatarModal
          bot={avatarEditBot}
          onSave={handleSaveBotAvatar}
          onRemove={handleRemoveBotAvatar}
          onClose={() => setAvatarEditBotId(null)}
        />
      )}
    </div>
  );
}

export default App;
