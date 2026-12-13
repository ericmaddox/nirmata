# Nirmata UI Design System ("Graphite Precision")

Grounded in `no-slop-ui` (Linear / Raycast / Zed discipline), `impeccable`, `better-ui`, and `frontend-design` standards.

## 1. Anti-Slop Rules (Strict)
- **No Tailwind navy-slate dark mode** (`#0f172a`, `#11161f`). Use true neutral graphite surfaces (`#0b0b0d`, `#101013`, `#16161a`, `#1e1e23`).
- **No pill/badge explosion.** Metadata is quiet inline text with `1px` vertical dividers and `6px` status dots. Reserve high-contrast badges strictly for action-required or critical states (`Approval Required`, `Sandbox Off`, `Kill Switch`).
- **No cards-inside-cards or dashed empty states.** Use surface elevation + `1px solid rgba(255,255,255,0.06)` hairlines.
- **No shouty ALL-CAPS labels everywhere.** Use refined sentence-case or subtle small-caps (`11px`, `500` weight).
- **No purple/blue gradients, no neon glows, no raw Unicode UI glyphs** (`✕`, `▾`, `▸`). Use `lucide-react` `1.5px`-stroke vector icons optically aligned to text.
- **No thick (`>2px`) colored side borders.** Maximum `2px` accent bar on inline approval cards.

## 2. Color Tokens
- `--bg-canvas`: `#0b0b0d` (center conversation stream)
- `--bg-rail`: `#101013` (top bar, left roster, right workbench)
- `--bg-elevated`: `#16161a` (composer, active cards, code headers)
- `--bg-code`: `#09090b` (code blocks, terminal surface)
- `--bg-hover`: `rgba(255, 255, 255, 0.045)`
- `--bg-selected`: `rgba(255, 255, 255, 0.075)`
- `--border-hairline`: `rgba(255, 255, 255, 0.06)`
- `--border-default`: `rgba(255, 255, 255, 0.10)`
- `--border-focus`: `rgba(255, 255, 255, 0.22)`
- `--text-primary`: `#ededef`
- `--text-secondary`: `#a1a1aa`
- `--text-muted`: `#8e8e98`
- `--accent-primary-bg`: `#ededef` / `--accent-primary-fg`: `#0b0b0d` (Linear/Vercel neutral-white primary button)
- `--semantic-emerald`: `#34d399` (enforced sandbox, verified chain, completed)
- `--semantic-amber`: `#f59e0b` (approval required, caution)
- `--semantic-red`: `#f87171` (kill switch, denied, tampered)

## 3. Typography & Spacing
- **Sans:** `Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif` (`font-feature-settings: "cv02", "cv03", "cv04", "cv11"`)
- **Mono:** `"JetBrains Mono", "Cascadia Code", "Fira Code", Consolas, monospace`
- **Tabular numbers:** `font-variant-numeric: tabular-nums` on every counter, token readout, speed metric, and timestamp.
- **Grid:** Strict `4 / 8 / 12 / 16 / 20 / 24px` spacing scale.
- **Radii:** `6px` buttons/inputs/rows, `8px` cards/code blocks, `12px` floating composer.
- **Readable measure:** Center transcript and floating composer capped at `max-width: 740px`, centered with generous breathing room.
