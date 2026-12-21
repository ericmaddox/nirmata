import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { BotSummary, TeamRoomMessage } from "../types";
import { TeamRoom } from "./TeamRoom";

const BOTS: BotSummary[] = [
  {
    id: "coordinator",
    name: "Coordinator",
    role: "lead",
    description: "Lead coordinator bot",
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
    description: "Rust and systems engineering worker",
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
  it("shows @mention autocomplete with bot details and inserts the selected bot id", () => {
    render(
      <TeamRoom
        bots={BOTS}
        messages={[]}
        sending={false}
        errorMessage={null}
        onDismissError={vi.fn()}
        onSendMessage={vi.fn()}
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
    expect(option.textContent).toContain("Rust and systems engineering worker");
    fireEvent.mouseDown(option);
    expect(input.value).toBe("@forge ");
  });

  it("updates the live routing target pill from lead default to mentioned bot", () => {
    render(
      <TeamRoom
        bots={BOTS}
        messages={[]}
        sending={false}
        errorMessage={null}
        onDismissError={vi.fn()}
        onSendMessage={vi.fn()}
        onReset={vi.fn()}
        onOpenBot={vi.fn()}
      />,
    );

    expect(screen.getByText("→ @coordinator")).toBeTruthy();

    const input = screen.getByPlaceholderText(
      /Message Team Room/i,
    ) as HTMLTextAreaElement;
    fireEvent.change(input, {
      target: { value: "@forge list files", selectionStart: 17 },
    });

    expect(screen.getByText("→ @forge")).toBeTruthy();
    expect(screen.queryByText("→ @coordinator")).toBeNull();
  });

  it("renders formatted bot replies, preserves code blocks, and wires Reset & Open Bot", () => {
    const onOpenBot = vi.fn();
    const onReset = vi.fn();
    const messages: TeamRoomMessage[] = [
      {
        id: "m-1",
        timestamp_ms: 1766275200000,
        role: "user",
        sender: "user",
        sender_name: "You",
        targets: ["forge"],
        content: "@forge list files in your workspace",
      },
      {
        id: "m-2",
        timestamp_ms: 1766275202000,
        role: "assistant",
        sender: "forge",
        sender_name: "Forge",
        content:
          "Directory listing:\n- `README.md`\n- `hello_world.py`\n\n```python\nprint('Hello, World!')\n```",
        evidence_bot_id: "forge",
      },
    ];

    render(
      <TeamRoom
        bots={BOTS}
        messages={messages}
        sending={false}
        errorMessage={null}
        onDismissError={vi.fn()}
        onSendMessage={vi.fn()}
        onReset={onReset}
        onOpenBot={onOpenBot}
      />,
    );

    expect(screen.getByText("README.md")).toBeTruthy();
    expect(screen.getByText("print('Hello, World!')")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: /Open Forge/i }));
    expect(onOpenBot).toHaveBeenCalledWith("forge");

    const resetBtn = screen.getByRole("button", { name: /Reset/i });
    expect(resetBtn.hasAttribute("disabled")).toBe(false);
    fireEvent.click(resetBtn);
    expect(onReset).toHaveBeenCalledTimes(1);
  });

  it("disables Reset when Team Room history is empty", () => {
    render(
      <TeamRoom
        bots={BOTS}
        messages={[]}
        sending={false}
        errorMessage={null}
        onDismissError={vi.fn()}
        onSendMessage={vi.fn()}
        onReset={vi.fn()}
        onOpenBot={vi.fn()}
      />,
    );

    const resetBtn = screen.getByRole("button", { name: /Reset/i });
    expect(resetBtn.hasAttribute("disabled")).toBe(true);
  });
});
