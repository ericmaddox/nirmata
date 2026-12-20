import { expect, test } from "@playwright/test";

const MOCK_BOTS = [
  {
    id: "coordinator",
    name: "Coordinator",
    role: "lead",
    description: "Lead coordinator bot",
    status: "idle",
    provider: "ollama",
    model: "qwen3-coder:30b",
    budget: {},
    profile: "lead_coordinator",
    skills: { coordination: true },
    daily_actions: 2,
    daily_action_cap: 150,
    taint_state: { status: "clean" },
    approval_mode: "ask",
  },
  {
    id: "forge",
    name: "Forge",
    role: "worker",
    description: "Systems engineering worker bot",
    status: "idle",
    provider: "ollama",
    model: "qwen3-coder:30b",
    budget: {},
    profile: "workspace_writer",
    skills: {},
    daily_actions: 1,
    daily_action_cap: 200,
    taint_state: { status: "clean" },
    approval_mode: "ask",
  },
];

function makeSession(botId: string, approvalMode: "ask" | "turbo", approvalResolved: boolean) {
  return {
    bot_id: botId,
    status: approvalResolved ? "idle" : "waiting_approval",
    messages: [
      { role: "user", content: "Delegate hello world to Forge" },
      {
        role: "assistant",
        content: "",
        tool_calls: [
          {
            id: "tc-handoff-1",
            type: "function",
            function: { name: "handoff", arguments: "{}" },
          },
          {
            id: "tc-handoff-2",
            type: "function",
            function: { name: "handoff", arguments: "{}" },
          },
        ],
      },
      { role: "assistant", content: "Forge completed the task." },
    ],
    tool_cards: [
      {
        id: "card-1",
        tool_name: "handoff",
        args: { to_bot: "forge", assignment: "Create hello.py" },
        status: "completed",
        output: JSON.stringify({
          from_bot: "coordinator",
          to_bot: "forge",
          handoff_id: "h-1",
          evidence_tape_ref: "forge#seq=1..3",
          status: "verified",
          summary: "Created hello.py cleanly.",
        }),
        exit_code: 0,
        changed_files: [],
        risk_class: "write",
        run_id: "run-1",
        started_at_ms: 1000,
        completed_at_ms: 3000,
        tool_call_id: "tc-handoff-1",
      },
      ...(approvalResolved
        ? []
        : [
            {
              id: "card-2",
              tool_name: "python",
              args: {
                code: "print('Hello, World!')",
                interpreter: "/usr/local/bin/python3",
                timeout_ms: 15000,
                max_output_bytes: 65536,
              },
              status: "needs_approval",
              output: "Approval required (tok-e2e-1)",
              exit_code: null,
              changed_files: [],
              risk_class: "destructive",
              run_id: "run-1",
              tool_call_id: "tc-handoff-2",
            },
          ]),
    ],
    workbench: {
      diffs: [],
      terminal_lines: [],
      browser_screenshot_b64: null,
      prompt_tokens: 1200,
      completion_tokens: 150,
      reasoning_tokens: 0,
      max_context_tokens: 131072,
      tokens_per_sec: 42,
    },
    skills: { coordination: true },
    pending_approvals: approvalResolved
      ? []
      : [
          {
            token_id: "tok-e2e-1",
            bot_id: "forge",
            tool_name: "python",
            argv: null,
            resolved_paths: ["/tmp/nirmata/bots/forge/workspace"],
            raw_args: {
              code: "print('Hello, World!')",
              interpreter: "/usr/local/bin/python3",
              timeout_ms: 15000,
              max_output_bytes: 65536,
            },
            reason: "shell/script interpreter execution requires approval",
            is_repaired: false,
            proposal: {
              tool_name: "python",
              argv: null,
              resolved_paths: ["/tmp/nirmata/bots/forge/workspace"],
              raw_args: { code: "print('Hello, World!')" },
              is_repaired: false,
            },
          },
        ],
    daily_actions: 2,
    taint_state: { status: "clean" },
    approval_mode: approvalMode,
  };
}

test("core workbench flow: collapsed activity, approval card, Turbo toggle, and Stop all", async ({
  page,
}) => {
  let approvalMode: "ask" | "turbo" = "ask";
  let approvalResolved = false;
  let globalKillCalled = false;

  await page.route("http://127.0.0.1:7742/api/**", async (route) => {
    const url = new URL(route.request().url());
    const method = route.request().method();

    if (url.pathname === "/api/health") {
      return route.fulfill({
        json: {
          status: "ok",
          sandbox_backend: "linux-landlock",
          sandbox_enforced: true,
          bot_count: 2,
          global_killed: globalKillCalled,
          auth_enabled: false,
        },
      });
    }
    if (url.pathname === "/api/bots") {
      return route.fulfill({
        json: MOCK_BOTS.map((b) =>
          b.id === "coordinator" ? { ...b, approval_mode: approvalMode } : b,
        ),
      });
    }
    if (url.pathname.endsWith("/session")) {
      const botId = url.pathname.split("/")[3] ?? "coordinator";
      return route.fulfill({
        json: makeSession(botId, approvalMode, approvalResolved),
      });
    }
    if (url.pathname.endsWith("/approval-mode") && method === "POST") {
      const body = route.request().postDataJSON() as { approval_mode: "ask" | "turbo" };
      approvalMode = body.approval_mode;
      return route.fulfill({
        json: { bot_id: "coordinator", approval_mode: approvalMode },
      });
    }
    if (url.pathname === "/api/approvals/tok-e2e-1/approve" && method === "POST") {
      approvalResolved = true;
      return route.fulfill({
        json: { status: "completed", assistant_message: "Hello, World!" },
      });
    }
    if (url.pathname === "/api/kill-all" && method === "POST") {
      globalKillCalled = true;
      return route.fulfill({
        json: { killed_bots: ["coordinator", "forge"], global_killed: true },
      });
    }
    if (url.pathname.endsWith("/tape")) {
      return route.fulfill({ json: { bot_id: "coordinator", entries: [], chain_valid: true } });
    }
    if (url.pathname.endsWith("/memory")) {
      return route.fulfill({ json: { bot_id: "coordinator", entries: [] } });
    }
    if (url.pathname.endsWith("/snapshots")) {
      return route.fulfill({ json: { bot_id: "coordinator", snapshots: [] } });
    }
    if (url.pathname.endsWith("/schedules")) {
      return route.fulfill({ json: [] });
    }
    return route.fulfill({ json: {} });
  });

  await page.goto("/");

  // 1. Roster loads and pending Python approval card is visible without expanding.
  await expect(page.getByText("Coordinator").first()).toBeVisible();
  await expect(page.getByText("print('Hello, World!')", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: /Approve & execute/i })).toBeVisible();

  // 2. Approve the pending card and confirm it resolves.
  await page.getByRole("button", { name: /Approve & execute/i }).click();
  await expect(page.getByRole("button", { name: /Approve & execute/i })).toHaveCount(0);

  // 3. Toggle Turbo via confirmation popover, then switch back to Ask.
  await page.getByRole("radio", { name: /Turbo/i }).click();
  await expect(page.getByText(/Enable Turbo for Coordinator\?/i)).toBeVisible();
  await page.getByRole("button", { name: /Enable Turbo/i }).click();
  await expect(page.getByRole("radio", { name: /Turbo/i })).toHaveAttribute("aria-checked", "true");

  await page.getByRole("radio", { name: /^Ask$/i }).click();
  await expect(page.getByRole("radio", { name: /^Ask$/i })).toHaveAttribute("aria-checked", "true");

  // 4. Global Stop all button triggers /api/kill.
  await page.getByRole("button", { name: /Stop all/i }).click();
  await expect.poll(() => globalKillCalled).toBe(true);
});
