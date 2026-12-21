import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { BotSummary } from "../types";
import { TeamRoom } from "./TeamRoom";

const BOTS: BotSummary[] = [
  {
    id: "coordinator",
    name: "Coordinator",
    role: "lead",
    description: "Lead bot",
    profile: "lead_coordinator",
    model: "qwen2.5-coder:3b",
    provider: "ollama",
    status: "idle",
    approval_mode: "ask",
    budget: {},
    daily_actions: 0,
    daily_action_cap: 150,
    skills: {},
    taint_state: { status: "clean" },
  },
  {
    id: "forge",
    name: "Forge",
    role: "worker",
    description: "Worker bot",
    profile: "workspace_writer",
    model: "qwen2.5-coder:3b",
    provider: "ollama",
    status: "idle",
    approval_mode: "ask",
    budget: {},
    daily_actions: 0,
    daily_action_cap: 150,
    skills: {},
    taint_state: { status: "clean" },
  },
];

describe("TeamRoom", () => {
  it("shows @mention autocomplete and inserts the selected bot id", () => {
    const onSend = vi.fn();
    render(
      <TeamRoom
        bots={BOTS}
        messages={[]}
        sending={false}
        errorMessage={null}
        onDismissError={vi.fn()}
        onSendMessage={onSend}
        onReset={vi.fn()}
        onOpenBot={vi.fn()}
      />,
    );

    const input = screen.getByPlaceholderText(
      /Message Team Room/i,
    ) as HTMLTextAreaElement;
    fireEvent.change(input, {
      target: { value: "@fo", selectionStart: 3 },
    });

    const option = screen.getByRole("option", { name: /@forge/i });
    fireEvent.mouseDown(option);
    expect(input.value).toBe("@forge ");
  });
});
