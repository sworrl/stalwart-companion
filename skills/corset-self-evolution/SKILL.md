---
name: corset-self-evolution
description: Safe self-modification, verification, rollback, and evolution shadowing playbook for Stalwart Corset. Read this skill BEFORE editing any Corset Rust backend or corset-ui frontend files so changes are gated, backed up, health-verified, and auto-rolled back on failure.
---

# Stalwart Corset Self-Evolution & Safe Modification Playbook

You are equipped to modify your own codebase safely without breaking the running desktop app or losing operator sessions. Always follow this exact protocol whenever editing Stalwart Corset's own Rust or UI code.

## 1. Architecture Map (Where Things Live)

- **Backend Server (`stalwart-rust/crates/stalwart-server/src/`)**:
  - `routes.rs`: HTTP/SSE routes (`/api/chat`, `/api/corset/state`, `/api/corset/ui/reload`, `/api/corset/file*`, `/api/corset/self-improve`), chat loop, streaming tool calls, and SSE events (`stream_token`, `tool_call`, `tool_result`, `workspace_pane`, `self_improve`).
  - `tools.rs`: Native agent tool dispatcher (`execute_agent_tool`), route classifier (`classify_tool_route`), system prompt (`build_agent_system_prompt`), `update_workspace_pane`, `safe_self_modify`, `assemview`, and unit tests.
  - `evolution.rs`: Persistent Self-Evolution Engine (`EvolutionEngine`), `state/self-improve/journal.json`, `record_shadow_epoch`, `step_once`, `set_focus`.
  - `selftasks.rs`: Autonomous task execution, reasoning budgets, headless/windowed runners.
- **Core Library (`stalwart-rust/crates/stalwart-core/src/`)**:
  - `ollama.rs`: Context budgets (`DEFAULT_NUM_CTX`), compaction, vision model helpers.
  - `workspace.rs`: Safe path resolution, rich file metadata, ZIP inspection.
  - `search.rs`: Tor/Proton search routing, DDG bot-challenge detection, HTTP header probing.
  - `cve.rs`: Local BM25 + 3-gram CVE + CISA KEV search engine.
- **Frontend UI (`corset-ui/`)**:
  - `index.html`: Shell mounts (`liquidBrainLayer`, `neuralCortexMount`).
  - `app.js`: Single-page UI state, rich Markdown + clickable token renderer (`renderMarkdown`, `enrichRichHtml`, `renderRichText`), bespoke per-conversation right-side workspace & SVG task gauge (`synthesizeSessionWorkspace`, `renderWorkspacePane`), drill-down modals, SSE ingestion, session persistence.
  - `styles.css`: Dark/light theme tokens, `.rich-doc`, `.rc-chip`/`.rc-pill`, `.ws-pane` workspace & gauge styles.
- **Safety Gate & Packaging (`tools/`, `installer/`)**:
  - `tools/validate_ui.py`: Validates CSS brace depth, JS duplicate top-level declarations, required DOM/JS symbols, and full JS lexical/template-literal delimiter balance.
  - `tools/safe_self_modify.ps1`: Runs UI validator -> `cargo test --workspace` -> `cargo build --release -p stalwart-server` -> backups -> swaps binary/UI -> health-checks `http://127.0.0.1:4173/api/status` (with automatic rollback on failure) -> triggers `/api/corset/ui/reload`.

## 2. Mandatory Safety Rules (Never Violate)

1. **Always inspect target lines first** with `read_file` or `grep_search` before editing.
2. **Never kill `stalwart-window.exe`** when deploying backend or UI changes. The WebView2 window polls `/api/status` (`ui_version`) and hot-reloads in place via `POST /api/corset/ui/reload`.
3. **Never overwrite operator state or signed wrappers**: never write directly to `state/corset/state.json`, `stalwart-window.exe`, or `stalwart-corset.exe`.
4. **Always escape HTML (`esc(...)`)** in `corset-ui/app.js` for any user text, model output, file paths, CVEs, or corpus items injected into the DOM.
5. **Keep top-level JS symbols unique**: never redeclare a top-level `function`, `const`, or `let` that already exists in `corset-ui/app.js`.
6. **Check PowerShell 5.1 compatibility**: never use `&&` in `run_shell` or `.ps1` scripts; write files UTF-8 without BOM.

## 3. Exact Modification Workflow

1. **Set Focus / Intent**: Before big self-edits, notify or focus the evolution engine on what you are changing.
2. **Edit Incrementally**: Make targeted `edit_file` changes to `corset-ui/` and/or `stalwart-rust/`.
3. **Verify Before Swapping Live (`safe_self_modify` with `action: "verify"`)**:
   - Runs `tools/validate_ui.py` AND `cargo test --workspace`.
   - Fix any failure before ever attempting deploy.
4. **Safe Deploy (`safe_self_modify` with `action: "deploy"`)**:
   - Builds `--release`, snapshots live `stalwart-rust-server.exe` + `corset-ui` to `backups/<timestamp>`, swaps live server + UI + tools, waits for `http://127.0.0.1:4173/api/status` HTTP 200, and automatically rolls back if health check fails.
   - Triggers `/api/corset/ui/reload` so the operator sees changes immediately.
5. **Rollback If Needed (`safe_self_modify` with `action: "rollback"`)**:
   - Restores the latest snapshot from `backups/LATEST.txt` cleanly.
6. **Commit Shadowed Epoch (`safe_self_modify` with `action: "shadow_log"`)**:
   - After verification/deploy passes, log `{action: "shadow_log", title, summary, files, verification, rules}` so the Self-Evolution Engine records what changed, how it was verified, and what invariant rules were learned.

## 4. Tailoring the Right-Side Bespoke Workspace

Whenever you work on any substantial task (code refactor, RE/AssemView session, recon, research, docs), keep the operator's right-side Workspace synchronized via `update_workspace_pane`:
- Set a clear `domain`, `title`, `subtitle`, and realistic `gauge` (`percent` 0-100, `status`, `tone`, plus 2-4 `submetrics`).
- Populate color-coded `sections` (`usefulness`: `critical` | `high` | `verified` | `hypothesis` | `medium` | `low`, plus `file_path`, `cve_id`, or `drilldown_prompt` when actionable).
- Include `controls` tailored to the task so the operator can filter, inspect files/binaries, re-verify, or trigger next actions in one click.
