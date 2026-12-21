import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { RulesDrawer } from "./RulesDrawer";

describe("RulesDrawer", () => {
  it("lists allow and block rules, flags legacy inert rules, and deletes a rule via the API callback", async () => {
    const onGetRules = vi.fn().mockResolvedValue({
      bot_id: "forge",
      allow_rules: ["python:a1b2c3d4e5f60708", "python"],
      block_rules: ["file_write"],
    });
    const onDeleteRule = vi.fn().mockResolvedValue({
      bot_id: "forge",
      allow_rules: ["python"],
      block_rules: ["file_write"],
    });

    render(
      <RulesDrawer
        botId="forge"
        botName="Forge"
        onGetRules={onGetRules}
        onDeleteRule={onDeleteRule}
        onClose={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByText("python:a1b2c3d4e5f60708")).toBeTruthy();
      expect(screen.getByText("file_write")).toBeTruthy();
      expect(screen.getByText("Legacy · inert")).toBeTruthy();
    });

    fireEvent.click(
      screen.getByRole("button", {
        name: /Delete allow rule python:a1b2c3d4e5f60708/i,
      }),
    );

    await waitFor(() => {
      expect(onDeleteRule).toHaveBeenCalledWith(
        "forge",
        "allow",
        "python:a1b2c3d4e5f60708",
      );
      expect(screen.queryByText("python:a1b2c3d4e5f60708")).toBeNull();
    });
  });
});
