import { describe, expect, it } from "vitest";
import {
  buildTranscriptLayout,
  detectMalformedToolCallSummary,
  formatToolActionSummary,
  parseHandoffCard,
} from "./toolActivity";
import type { ChatMessage, PendingApproval, ToolCard } from "./types";

function makeCard(overrides: Partial<ToolCard> = {}): ToolCard {
  return {
    id: "card-1",
    tool_name: "file_write",
    args: { path: "hello.py", content: "print('hi')" },
    status: "completed",
    output: "wrote 11 bytes",
    exit_code: 0,
    changed_files: [],
    risk_class: "write",
    is_repaired: false,
    ...overrides,
  };
}

describe("detectMalformedToolCallSummary", () => {
  it("returns null for normal prose findings", () => {
    expect(detectMalformedToolCallSummary("The script printed Hello, World!")).toBeNull();
    expect(detectMalformedToolCallSummary("")).toBeNull();
    expect(detectMalformedToolCallSummary(null)).toBeNull();
  });

  it("detects raw JSON and fenced tool-call summaries", () => {
    expect(
      detectMalformedToolCallSummary('{"name":"web_search","arguments":{"query":"rust"}}'),
    ).toBe("web_search");
    expect(
      detectMalformedToolCallSummary(
        '```json\n{"name":"file_exec","arguments":{"path":"hello.py"}}\n```',
      ),
    ).toBe("file_exec");
    expect(
      detectMalformedToolCallSummary('{"to_bot":"forge","assignment":"run code"}'),
    ).toBe("handoff");
  });
});

describe("formatToolActionSummary", () => {
  it("formats common tools into concise plain-language lines", () => {
    expect(formatToolActionSummary(makeCard())).toBe("Write hello.py");
    expect(
      formatToolActionSummary(
        makeCard({ tool_name: "python", args: { code: "print(1)" } }),
      ),
    ).toBe("Run Python snippet");
  });
});

describe("parseHandoffCard", () => {
  it("parses structured handoff output and flags malformed summary JSON", () => {
    const card = makeCard({
      tool_name: "handoff",
      args: { to_bot: "forge", assignment: "Run hello world" },
      output: JSON.stringify({
        from_bot: "coordinator",
        to_bot: "forge",
        handoff_id: "h-1",
        evidence_tape_ref: "forge#seq=10..12",
        status: "failed",
        summary: '{"name":"file_exec","arguments":{"path":"hello.py"}}',
      }),
    });

    const parsed = parseHandoffCard(card, "coordinator");
    expect(parsed).not.toBeNull();
    expect(parsed!.toBot).toBe("Forge");
    expect(parsed!.evidenceTapeRef).toBe("forge#seq=10..12");
    expect(parsed!.summaryIsMalformed).toBe(true);
    expect(parsed!.malformedToolName).toBe("file_exec");
  });
});

describe("buildTranscriptLayout", () => {
  it("anchors activity runs to their turn and matches pending approvals", () => {
    const messages: ChatMessage[] = [
      { role: "user", content: "Write and run hello.py" },
      {
        role: "assistant",
        content: "",
        tool_calls: [
          {
            id: "tc-1",
            type: "function",
            function: { name: "file_write", arguments: "{}" },
          },
          {
            id: "tc-2",
            type: "function",
            function: { name: "python", arguments: "{}" },
          },
        ],
      },
      { role: "assistant", content: "Done." },
      { role: "user", content: "Second question" },
      { role: "assistant", content: "Second answer." },
    ];
    const completedCard = makeCard({
      id: "card-ok",
      status: "completed",
      run_id: "run-1",
      tool_call_id: "tc-1",
    });
    const pendingCard = makeCard({
      id: "card-pending",
      tool_name: "python",
      args: { code: "print('hi')" },
      status: "needs_approval",
      output: "Approval required (tok-123)",
      run_id: "run-1",
      tool_call_id: "tc-2",
    });
    const approval: PendingApproval = {
      token_id: "tok-123",
      bot_id: "forge",
      tool_name: "python",
      raw_args: { code: "print('hi')" },
      resolved_paths: ["/tmp/workspace"],
      argv: null,
      reason: "interpreter requires approval",
      is_repaired: false,
      proposal: {
        tool_name: "python",
        argv: null,
        resolved_paths: ["/tmp/workspace"],
        raw_args: { code: "print('hi')" },
        is_repaired: false,
      },
    };

    const layout = buildTranscriptLayout(
      messages,
      [completedCard, pendingCard],
      [approval],
    );

    const activityItems = layout.items.filter((i) => i.kind === "activity_run");
    expect(activityItems).toHaveLength(1);
    const run = activityItems[0].run;
    expect(run.collapsibleCards.map((c) => c.id)).toEqual(["card-ok"]);
    expect(run.exceptionCards.map((c) => c.id)).toEqual(["card-pending"]);
    expect(layout.approvalsByCardId["card-pending"]?.token_id).toBe("tok-123");
    expect(layout.unmatchedApprovals).toHaveLength(0);
    // Activity run must appear before the second user message (anchored in history).
    const runIdx = layout.items.findIndex((i) => i.kind === "activity_run");
    const secondUserIdx = layout.items.findIndex(
      (i) => i.kind === "message" && i.message.content === "Second question",
    );
    expect(runIdx).toBeGreaterThan(-1);
    expect(runIdx).toBeLessThan(secondUserIdx);
  });
});
