import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CenterChat } from "./CenterChat";
import type { BotSessionResponse, BotSummary } from "../types";

afterEach(() => {
  cleanup();
});

const leadBot: BotSummary = {
  id: "coordinator",
  name: "Coordinator",
  role: "lead",
  description: "Lead coordinator",
  status: "idle",
  provider: "ollama",
  model: "qwen2.5-coder:3b",
  budget: {},
  profile: "lead_coordinator",
  skills: {},
  daily_actions: 0,
  daily_action_cap: 150,
  taint_state: { status: "clean" },
  approval_mode: "ask",
};

const emptySession: BotSessionResponse = {
  bot_id: "coordinator",
  status: "idle",
  messages: [],
  tool_cards: [],
  workbench: {
    terminal_lines: [],
    diffs: [],
    browser_screenshot_b64: null,
    prompt_tokens: 0,
    completion_tokens: 0,
    reasoning_tokens: 0,
    max_context_tokens: 16384,
    tokens_per_sec: 0,
  },
  skills: {},
  pending_approvals: [],
  daily_actions: 0,
  taint_state: { status: "clean" },
  approval_mode: "ask",
};

function renderCenterChat(
  botOverrides: Partial<BotSummary> = {},
  onSetApprovalMode = vi.fn().mockResolvedValue(undefined),
) {
  const bot: BotSummary = { ...leadBot, ...botOverrides };
  const session: BotSessionResponse = {
    ...emptySession,
    bot_id: bot.id,
    approval_mode: bot.approval_mode,
  };
  render(
    <CenterChat
      bot={bot}
      bots={[bot]}
      session={session}
      createDrawerOpen={false}
      modelDrawerOpen={false}
      mcpDrawerOpen={false}
      composerDraft={null}
      streamingReply=""
      sending={false}
      resolvingToken={null}
      resettingBotId={null}
      clearingTaintBotId={null}
      runningOvernight={false}
      dispatchingHandoff={false}
      morningReport={null}
      handoffResult={null}
      errorMessage={null}
      onCloseCreateDrawer={vi.fn()}
      onCloseModelDrawer={vi.fn()}
      onCloseMcpDrawer={vi.fn()}
      onCreateBot={vi.fn()}
      onDraftWithLoom={vi.fn()}
      onGetOnboardingModels={vi.fn()}
      onPullModel={vi.fn()}
      onGetProvidersStatus={vi.fn()}
      onSetProviderKey={vi.fn()}
      onDeleteProviderKey={vi.fn()}
      onUpdateBotModel={vi.fn()}
      onGetBotMcp={vi.fn()}
      onPinBotMcpTool={vi.fn()}
      onListSchedules={vi.fn().mockResolvedValue([])}
      onCreateSchedule={vi.fn()}
      onToggleSchedule={vi.fn()}
      onResetSchedule={vi.fn()}
      onDeleteSchedule={vi.fn()}
      onDismissError={vi.fn()}
      onDismissMorningReport={vi.fn()}
      onDismissHandoffResult={vi.fn()}
      onSendMessage={vi.fn()}
      onApprove={vi.fn()}
      onDeny={vi.fn()}
      onResetBot={vi.fn()}
      onClearTaint={vi.fn()}
      onSetApprovalMode={onSetApprovalMode}
      onRunOvernight={vi.fn()}
      onDispatchHandoff={vi.fn()}
    />,
  );
  return { onSetApprovalMode };
}

describe("CenterChat Ask | Turbo toggle", () => {
  it("opens confirmation popover on Turbo click with Lead propagation notice and calls onSetApprovalMode on confirm", () => {
    const { onSetApprovalMode } = renderCenterChat({ approval_mode: "ask" });

    fireEvent.click(screen.getByRole("radio", { name: /Turbo/i }));
    expect(onSetApprovalMode).not.toHaveBeenCalled();
    expect(screen.getByText(/Enable Turbo for Coordinator\?/i)).toBeInTheDocument();
    expect(screen.getByText(/tasks it delegates/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Enable Turbo/i }));
    expect(onSetApprovalMode).toHaveBeenCalledWith("coordinator", "turbo");
  });

  it("switches back from Turbo to Ask immediately without confirmation", () => {
    const { onSetApprovalMode } = renderCenterChat({ approval_mode: "turbo" });

    fireEvent.click(screen.getByRole("radio", { name: /^Ask$/i }));
    expect(onSetApprovalMode).toHaveBeenCalledWith("coordinator", "ask");
  });
});
