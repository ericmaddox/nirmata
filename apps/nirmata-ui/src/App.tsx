import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  DEFAULT_DAEMON_URL,
  DaemonApiClient,
  DaemonWsClient,
  normalizeBaseUrl,
} from "./api";
import { CenterChat } from "./components/CenterChat";
import { LeftRoster } from "./components/LeftRoster";
import { RightWorkbench } from "./components/RightWorkbench";
import { TopBar } from "./components/TopBar";
import type {
  BotSessionResponse,
  BotSummary,
  ConnectionState,
  DaemonEvent,
  HealthResponse,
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
  const [connectionState, setConnectionState] =
    useState<ConnectionState>("disconnected");
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [bots, setBots] = useState<BotSummary[]>([]);
  const [selectedBotId, setSelectedBotId] = useState<string | null>(null);
  const [sessions, setSessions] = useState<Record<string, BotSessionResponse>>({});

  const [sending, setSending] = useState(false);
  const [resolvingToken, setResolvingToken] = useState<string | null>(null);
  const [togglingSkillKey, setTogglingSkillKey] = useState<string | null>(null);
  const [killingBotId, setKillingBotId] = useState<string | null>(null);
  const [killingAll, setKillingAll] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const selectedBotIdRef = useRef<string | null>(selectedBotId);
  selectedBotIdRef.current = selectedBotId;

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

  const refreshAll = useCallback(async () => {
    try {
      const [h, botList] = await Promise.all([api.getHealth(), api.listBots()]);
      setHealth(h);
      setBots(botList);
      setErrorMessage(null);

      const currentSelected = selectedBotIdRef.current;
      const nextSelected =
        currentSelected && botList.some((b) => b.id === currentSelected)
          ? currentSelected
          : botList[0]?.id ?? null;

      if (nextSelected !== currentSelected) {
        setSelectedBotId(nextSelected);
      }
      if (nextSelected) {
        await fetchSession(nextSelected);
      }
    } catch (err) {
      setHealth(null);
      setErrorMessage(
        `Unable to reach daemon at ${daemonUrl}: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }, [api, daemonUrl, fetchSession]);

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
        case "chat_message_added": {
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
          void refreshAll();
          break;
        }
      }
    },
    [refreshAll],
  );

  // Connect WebSocket and bootstrap state whenever daemonUrl changes.
  useEffect(() => {
    void refreshAll();

    const ws = new DaemonWsClient(daemonUrl, {
      onEvent: handleDaemonEvent,
      onStateChange: (state) => {
        setConnectionState(state);
        if (state === "connected") {
          void refreshAll();
        }
      },
    });
    ws.connect();

    return () => {
      ws.close();
    };
  }, [daemonUrl, handleDaemonEvent, refreshAll]);

  // Load session whenever user switches selected bot.
  useEffect(() => {
    if (selectedBotId) {
      void fetchSession(selectedBotId);
    }
  }, [selectedBotId, fetchSession]);

  const handleChangeDaemonUrl = (rawUrl: string) => {
    const normalized = normalizeBaseUrl(rawUrl);
    setDaemonUrl(normalized);
    try {
      window.localStorage.setItem(STORAGE_URL_KEY, normalized);
    } catch {
      // Ignore storage write errors.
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
      await fetchSession(selectedBotId);
      const updatedBots = await api.listBots();
      setBots(updatedBots);
    } catch (err) {
      setErrorMessage(
        `Chat turn failed: ${err instanceof Error ? err.message : String(err)}`,
      );
      await fetchSession(selectedBotId);
    } finally {
      setSending(false);
    }
  };

  const handleApprove = async (tokenId: string) => {
    setResolvingToken(tokenId);
    setErrorMessage(null);
    try {
      await api.approveToken(tokenId);
      if (selectedBotId) {
        await fetchSession(selectedBotId);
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

  const handleDeny = async (tokenId: string) => {
    setResolvingToken(tokenId);
    setErrorMessage(null);
    try {
      await api.denyToken(tokenId);
      if (selectedBotId) {
        await fetchSession(selectedBotId);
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

  const activeBot = bots.find((b) => b.id === selectedBotId) ?? null;
  const activeSession = selectedBotId ? sessions[selectedBotId] ?? null : null;

  return (
    <div className="app-shell">
      <TopBar
        daemonUrl={daemonUrl}
        onChangeDaemonUrl={handleChangeDaemonUrl}
        connectionState={connectionState}
        health={health}
        activeBot={activeBot}
        tokensPerSec={activeSession?.workbench.tokens_per_sec ?? 0}
        killingAll={killingAll}
        onKillAll={handleKillAll}
      />

      <div className="workspace-grid">
        <LeftRoster
          bots={bots}
          selectedBotId={selectedBotId}
          onSelectBot={setSelectedBotId}
          onKillBot={handleKillBot}
          onToggleSkill={handleToggleSkill}
          togglingSkillKey={togglingSkillKey}
          killingBotId={killingBotId}
        />

        <CenterChat
          bot={activeBot}
          session={activeSession}
          sending={sending}
          resolvingToken={resolvingToken}
          errorMessage={errorMessage}
          onDismissError={() => setErrorMessage(null)}
          onSendMessage={handleSendMessage}
          onApprove={handleApprove}
          onDeny={handleDeny}
        />

        <RightWorkbench workbench={activeSession?.workbench ?? null} />
      </div>
    </div>
  );
}

export default App;
