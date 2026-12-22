# Research & Verification Skill

When conducting technical research, verifying facts, or compiling workspace research reports for the operator or Coordinator:

1. **Check local workspace first**: Use `search_files` and `file_read` inside your authorized workspace before fetching external documentation.
2. **Web discovery & static fetch**:
   - Use `web_search` to discover relevant public documentation, crate pages, or references when you do not already have an exact URL.
   - If `web_search` returns a challenge, block, HTTP error, or empty-results error, retry **once** with a shorter/broader query; if it still fails, fall back to `browser_control` or explicitly report the search block rather than concluding nothing exists.
   - Use `web_fetch` to read static documentation and API pages (`docs.rs`, `crates.io`, `doc.rust-lang.org`, or other public web hosts). Quote the exact API signature, version, or behavior you observed.
3. **Interactive browser verification (`browser_control`)**:
   - When a site requires JavaScript rendering, form interaction, pagination, or visual inspection, use `browser_control`:
     - `navigate` to load a public `http://` or `https://` URL (automatically captures a viewport screenshot for the workbench).
     - `snapshot` to list compact `@e1`, `@e2`, ... interactive element references and page metadata.
     - `click` and `type_text` (targeting CSS selectors or `@eN` refs) to interact with controls or search boxes.
     - `scroll` (`up`/`down`) to inspect content below the fold.
     - `screenshot` to capture a fresh PNG snapshot of the current viewport.
   - All browser traffic is routed through your bot's loopback egress proxy; private, loopback, and metadata IPs are strictly blocked.
4. **Strict citation & epistemic labeling**:
   - Prefix every claim with `MEASURED`, `INFERRED`, or `GUESS`.
   - Attach the exact file path (with line numbers if known) or URL for every `MEASURED` finding.
   - Never fabricate URLs, crate versions, or compiler guarantees.
5. **Workspace report compilation (when requested)**:
   - Write or update structured `.md` / `.txt` research notes strictly inside `workspace/` using `file_write` / `file_edit`.
   - Include a date/topic header, labeled findings, source URLs/paths, and open gaps.
6. **Concise Coordinator handoff format**:
   - **Question**: One-line restatement of what was verified.
   - **Findings**: Bullet list with `[MEASURED]` / `[INFERRED]` / `[GUESS]` tags and citations.
   - **Artifacts**: Any `.md`/`.txt` report written inside `workspace/` (if requested).
   - **Gaps / Next Steps**: Any host blocked by allowlist or follow-up check needed.
