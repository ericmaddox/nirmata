import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { PagesTab } from "./PagesTab";

describe("PagesTab CSP", () => {
  it("includes form-action 'none' and base-uri 'none' in sandboxed HTML srcDoc CSP", async () => {
    const onListPages = vi.fn().mockResolvedValue({
      pages: [
        {
          path: "index.html",
          kind: "html",
          size_bytes: 24,
          modified_ms: 1700000000000,
        },
      ],
    });
    const onGetPageContent = vi.fn().mockResolvedValue({
      bot_id: "forge",
      path: "index.html",
      kind: "html",
      size_bytes: 24,
      sha256: "abc123",
      content: "<h1>Hello</h1>",
    });

    const { container } = render(
      <PagesTab
        botId="forge"
        onListPages={onListPages}
        onGetPageContent={onGetPageContent}
      />,
    );

    const item = await screen.findByText("index.html");
    fireEvent.click(item);

    await waitFor(() => {
      const iframe = container.querySelector("iframe");
      expect(iframe).not.toBeNull();
      const srcDoc = iframe?.getAttribute("srcdoc") ?? "";
      expect(srcDoc).toContain("form-action 'none'");
      expect(srcDoc).toContain("base-uri 'none'");
    });
  });
});
