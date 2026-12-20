import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApprovalCard } from "./ApprovalCard";
import type { PendingApproval } from "../types";

afterEach(() => {
  cleanup();
});

const pythonApproval: PendingApproval = {
  token_id: "tok-py-1234567890",
  bot_id: "forge",
  tool_name: "python",
  raw_args: {
    code: "print('Hello, World!')",
    interpreter: "/Library/Frameworks/Python.framework/Versions/3.13/bin/python3.13",
    timeout_ms: 15000,
    max_output_bytes: 65536,
  },
  resolved_paths: ["/tmp/nirmata/bots/forge/workspace"],
  argv: null,
  reason: "shell/script interpreter execution requires approval",
  is_repaired: true,
  proposal: {
    tool_name: "python",
    argv: null,
    resolved_paths: ["/tmp/nirmata/bots/forge/workspace"],
    raw_args: {
      code: "print('Hello, World!')",
      interpreter: "/Library/Frameworks/Python.framework/Versions/3.13/bin/python3.13",
      timeout_ms: 15000,
      max_output_bytes: 65536,
    },
    is_repaired: true,
  },
};

describe("ApprovalCard", () => {
  it("renders Python code preview, interpreter metadata, repaired notice, and triggers Approve/Deny", () => {
    const onApprove = vi.fn();
    const onDeny = vi.fn();

    render(
      <ApprovalCard
        approval={pythonApproval}
        resolvingToken={null}
        onApprove={onApprove}
        onDeny={onDeny}
      />,
    );

    expect(screen.getByText("print('Hello, World!')")).toBeInTheDocument();
    expect(
      screen.getByText("/Library/Frameworks/Python.framework/Versions/3.13/bin/python3.13"),
    ).toBeInTheDocument();
    expect(screen.getByText("15s")).toBeInTheDocument();
    expect(screen.getByText("64 KiB")).toBeInTheDocument();
    expect(
      screen.getByText(/Arguments were extracted or repaired/i),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Approve & execute/i }));
    expect(onApprove).toHaveBeenCalledWith(pythonApproval.token_id);

    fireEvent.click(screen.getByRole("button", { name: /^Deny$/i }));
    expect(onDeny).toHaveBeenCalledWith(pythonApproval.token_id);
  });

  it("disables Approve/Deny while resolving", () => {
    render(
      <ApprovalCard
        approval={pythonApproval}
        resolvingToken={pythonApproval.token_id}
        onApprove={vi.fn()}
        onDeny={vi.fn()}
      />,
    );

    expect(screen.getByRole("button", { name: /Executing/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /^Deny$/i })).toBeDisabled();
  });
});
