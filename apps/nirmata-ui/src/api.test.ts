import { describe, expect, it } from "vitest";
import { formatFriendlyDaemonError } from "./api";

describe("formatFriendlyDaemonError", () => {
  it("translates daemon connection failures into actionable guidance", () => {
    const msg = formatFriendlyDaemonError("Failed to fetch", "http://127.0.0.1:7742");
    expect(msg).toContain("Could not reach Nirmata daemon");
    expect(msg).toContain("nirmata-cli daemon");
  });

  it("translates Ollama connection failures into startup guidance", () => {
    const msg = formatFriendlyDaemonError(
      "error sending request for url (http://127.0.0.1:11434/api/chat): connection refused",
      "http://127.0.0.1:7742",
    );
    expect(msg).toContain("ollama serve");
    expect(msg).toContain("Models");
  });

  it("augments missing-model errors with a Models drawer hint", () => {
    const msg = formatFriendlyDaemonError(
      "model 'qwen3-coder:30b' not found",
      "http://127.0.0.1:7742",
    );
    expect(msg).toContain("Models drawer");
  });
});
