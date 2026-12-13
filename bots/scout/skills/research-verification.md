# Research & Verification Skill

When conducting technical research, verifying facts, or compiling workspace research reports for the operator or Coordinator:

1. **Check local workspace first**: Use `search_files` and `file_read` inside your authorized workspace before fetching external documentation.
2. **Scoped documentation lookup**: Use `web_fetch` strictly against allowlisted hosts (`docs.rs`, `crates.io`, `doc.rust-lang.org`). Quote the exact API signature, version, or behavior you observed.
3. **Strict citation & epistemic labeling**:
   - Prefix every claim with `MEASURED`, `INFERRED`, or `GUESS`.
   - Attach the exact file path (with line numbers if known) or URL for every `MEASURED` finding.
   - Never fabricate URLs, crate versions, or compiler guarantees.
4. **Workspace report compilation (when requested)**:
   - Write or update structured `.md` / `.txt` research notes strictly inside `workspace/` using `file_write` / `file_edit`.
   - Include a date/topic header, labeled findings, source URLs/paths, and open gaps.
5. **Concise Coordinator handoff format**:
   - **Question**: One-line restatement of what was verified.
   - **Findings**: Bullet list with `[MEASURED]` / `[INFERRED]` / `[GUESS]` tags and citations.
   - **Artifacts**: Any `.md`/`.txt` report written inside `workspace/` (if requested).
   - **Gaps / Next Steps**: Any host blocked by allowlist or follow-up check needed.
