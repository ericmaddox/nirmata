import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { defaultRecipeForBot } from "../avatar/botAvatarPresets";
import type { BotSummary } from "../types";
import { BotAvatarModal } from "./BotAvatarModal";

const FORGE_BOT: BotSummary = {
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
};

describe("BotAvatarModal", () => {
  it("renders Design and Upload tabs and allows selecting shapes, eyes, and colors", () => {
    render(
      <BotAvatarModal
        bot={FORGE_BOT}
        onSave={vi.fn().mockResolvedValue(undefined)}
        onRemove={vi.fn().mockResolvedValue(undefined)}
        onClose={vi.fn()}
      />,
    );

    expect(
      screen.getByRole("dialog", { name: /Customize avatar for Forge/i }),
    ).toBeTruthy();

    // Switch shape to Cloud and eyes to Wink
    const cloudBtn = screen.getByRole("button", { name: "Cloud" });
    fireEvent.click(cloudBtn);
    expect(cloudBtn.className).toContain("active");

    const winkBtn = screen.getByRole("button", { name: "Wink" });
    fireEvent.click(winkBtn);
    expect(winkBtn.className).toContain("active");

    // Switch to Upload tab and verify raw SVG rejection
    fireEvent.click(screen.getByRole("tab", { name: /Upload Image/i }));
    expect(
      screen.getByText(/Drop an image here or click to browse/i),
    ).toBeTruthy();

    const fileInput = document.querySelector(
      'input[type="file"]',
    ) as HTMLInputElement;
    const svgFile = new File(["<svg></svg>"], "bad.svg", {
      type: "image/svg+xml",
    });
    fireEvent.change(fileInput, { target: { files: [svgFile] } });
    expect(screen.getByRole("alert").textContent).toContain("Raw SVG");
  });

  it("shows Remove Custom when bot has avatar_version and invokes onRemove", async () => {
    const onRemove = vi.fn().mockResolvedValue(undefined);
    const onClose = vi.fn();
    render(
      <BotAvatarModal
        bot={{
          ...FORGE_BOT,
          avatar_version: "abcdef123456",
          avatar_recipe: defaultRecipeForBot("forge"),
        }}
        onSave={vi.fn().mockResolvedValue(undefined)}
        onRemove={onRemove}
        onClose={onClose}
      />,
    );

    const removeBtn = screen.getByRole("button", { name: /Remove Custom/i });
    fireEvent.click(removeBtn);
    expect(onRemove).toHaveBeenCalledWith("forge");
  });

  it("returns distinct deterministic default recipes for built-in bots", () => {
    const c = defaultRecipeForBot("coordinator");
    const f = defaultRecipeForBot("forge");
    const l = defaultRecipeForBot("loom");
    const s = defaultRecipeForBot("scout");
    expect(new Set([c.shape, f.shape, l.shape, s.shape]).size).toBe(4);
    expect(new Set([c.color, f.color, l.color, s.color]).size).toBe(4);
  });
});
