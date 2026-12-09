---
name: assemview
description: Live x86-64 Windows reverse engineering, process/memory inspection, SoftICE console debugging, pointer-chain walking, L1-L7 full-stack snapshots, and .asv trace replay via the local AssemView tool and HTTP API on 127.0.0.1:17890 (https://github.com/sworrl/AssemView). Activate for disassembly, binary analysis, memory mapping/search, software inspection, module/export resolution, or debugging live processes on Windows.
---

# AssemView RE and Software Inspection Guide

AssemView (`assemview.exe` / `assemview-gui.exe`) runs locally when installed under `%LOCALAPPDATA%\Programs\AssemView` (or on `PATH`). Whenever it runs (`--gui`, `--tui`, or `--headless`), it serves an HTTP/1.1 JSON and NDJSON streaming API on `127.0.0.1:17890`.

Use the native `assemview` tool in Stalwart Corset directly instead of writing fragile raw shell loops. All calls go strictly over local loopback (`127.0.0.1:17890`, zero external traffic).

## 1. Starting and Checking AssemView

- Check if already running:
  `<tool_call>{"name":"assemview","args":{"action":"health"}}</tool_call>`
- Launch headless against a running process by name or PID:
  `<tool_call>{"name":"assemview","args":{"action":"start","process":"target.exe","headless":true}}</tool_call>`
  `<tool_call>{"name":"assemview","args":{"action":"start","pid":1234,"step":true,"headless":true}}</tool_call>`
- Launch and trace an executable from entry point in single-step debug mode:
  `<tool_call>{"name":"assemview","args":{"action":"start","launch":"C:\\path\\to\\app.exe","args":["--flag"],"step":true,"headless":true}}</tool_call>`
- Practice or smoke-test against the built-in x86-64 workload:
  `<tool_call>{"name":"assemview","args":{"action":"start","demo":true,"step":true,"headless":true}}</tool_call>`
- Open the native desktop GUI instead when visual triage is needed:
  `<tool_call>{"name":"assemview","args":{"action":"start","pid":1234,"gui":true,"headless":false}}</tool_call>`
- Stop any running AssemView process when finished:
  `<tool_call>{"name":"assemview","args":{"action":"stop"}}</tool_call>`

Note: Inspection actions (`processes`, `snapshot`, `registers`, `disasm`, `modules`, `memory_map`, etc.) automatically start `assemview.exe --headless --api-port 17890` if the API is not already listening. Pass `"port": <N>` to target a non-default `--api-port`.

## 2. Native `assemview` Tool Actions (HTTP API `127.0.0.1:17890`)

| Action | Backend Endpoint | Purpose and Required Args |
|---|---|---|
| `health` | `GET /api/v1/health` | Attached PID, process name, freeze state, sample count |
| `processes` | `GET /api/v1/processes` | Enumerate non-excluded processes (PID, PPID, arch, CPU%, working-set KB, threads) |
| `attach` | `POST /api/v1/attach` | Switch target live (`{"pid": 1234, "mode": "sample"\|"step"}`) |
| `snapshot` | `GET /api/v1/snapshot` | Current `CpuSnapshot` (mode, registers, diffed prev registers, disasm, stack, hex dump) |
| `full_snapshot` | `GET /api/v1/full-snapshot` | Latest cached frozen L1-L7 `FullSnapshot` |
| `capture_snapshot` | `POST /api/v1/snapshot/capture` | Freeze target, capture atomic L1-L7 full-stack snapshot + UI PNG + `.asvsnap.json`, thaw |
| `registers` | `GET /api/v1/registers` | Live and previous register states + active PID/TID |
| `disasm` | `GET /api/v1/disasm` | Disassembly window around `RIP` and resolved symbol |
| `modules` | `GET /api/v1/modules` | Loaded DLLs and executable images (`name`, `base`, `size`) |
| `breakpoints` | `GET /api/v1/breakpoints` | Active software `bpx` breakpoints and hardware `bpm` watchpoints |
| `memory_map` | `GET /api/v1/memory/map` | `VirtualQueryEx` regions (`base`, `size`, `protect`, `module`); optional `pid` |
| `memory_read` | `GET /api/v1/memory/read` | Read live bytes (`addr: "0x..."`, `len: 256`, optional `pid`); returns hex + ascii + bytes |
| `memory_write` | `POST /api/v1/memory/write` | Patch bytes with `VirtualProtectEx` + `FlushInstructionCache` (`addr: "0x..."`, `hex: "90 90"`) |
| `memory_dump` | `POST /api/v1/memory/dump` | Save raw `.bin` + `.bin.json` under `%USERPROFILE%\Documents\AssemView\dumps\` |
| `memory_search` | `POST /api/v1/memory/search` | Scan committed memory (`mode: "ascii"\|"utf16"\|"hex"`, `pattern`, `max_hits: 64`) |
| `memory_chain` | `POST /api/v1/memory/chain` | Walk 64-bit pointer chain (`base: "0x..."`, `offsets: [0, 16]`, `read_len: 32`) |
| `freeze` | `POST /api/v1/freeze` | Suspend all threads in the active target process |
| `thaw` | `POST /api/v1/thaw` | Resume threads in the active target process |
| `command` | `POST /api/v1/command` | Queue any SoftICE console command (`cmd: "u kernel32!CreateFileW"`) |

Real-time instruction streaming is also available via `curl -N http://127.0.0.1:17890/api/v1/stream` (`application/x-ndjson`) when recording or tailing live frames from `run_shell`.

## 3. SoftICE Console Commands (for `action: "command"`)

Pass any of these via `{"action":"command","cmd":"..."}`:

- `u [<addr|reg|mod!func>]`: Disassemble at an address or exported symbol (`u` returns to `RIP`).
- `d [<addr|reg|mod!func>]`: Dump 192 hex + ASCII bytes (`d rsp`, `d rcx`, `d 0x7FF600001000`).
- `map [filter]`: Filter committed/reserved virtual memory regions by module or protection.
- `dump <addr|reg> <len> [path]`: Dump a memory region to disk with JSON sidecar metadata.
- `e <addr|reg> <bytes...>`: Patch hex bytes at target address.
- `snap`: Freeze target and save L1-L7 snapshot + `.asvsnap.json`.
- `freeze` / `thaw`: Suspend or resume all threads in the target process.
- `bpx <addr|reg|mod!func>`: Set software `0xCC` execution breakpoint.
- `bpm <addr|reg> [w|rw|x] [1|2|4|8]`: Set hardware watchpoint (`DR0..DR3`, `DR7`).
- `bl` / `bc <id|*>`: List or clear breakpoints/watchpoints.
- `r <reg>=<hex_value>`: Modify a general-purpose register or `RIP` while paused.
- `g` / `t` / `p` / `so`: Go (run free), single-step (`t`), step over `call` (`p`), or step out (`so`).
- `s "<ascii>"` / `s u"<utf16>"` / `s <aa bb ?? cc>`: Search committed memory for ASCII/UTF-16 strings or masked hex signatures.
- `mod [filter]` / `exp <mod> [filter]`: List loaded DLLs or inspect PE exports on a module.

## 4. Standard RE and Software Inspection Workflows

### A. Fast Software Triage on a Running App or Binary
1. Start AssemView attached to the target (`{"action":"start","launch":"...","step":true}` or `processes` -> `attach`).
2. Pull `modules` and `memory_map` to map loaded DLLs, image bases, and RX/RW regions.
3. Run `disasm` and `registers` to inspect the active instruction window around `RIP`, stack slots (`RSP`), and branch targets.
4. Use `memory_search` (`ascii` and `utf16`) for URLs, config keys, error messages, cipher constants, or format markers.
5. Read interesting buffers with `memory_read` or walk structs with `memory_chain`, then `capture_snapshot` for an L1-L7 frozen state bundle.

### B. Tracing a Specific API Call or Function
1. Resolve export addresses with `{"action":"command","cmd":"exp winhttp Http"}` or `exp kernel32 CreateFile`.
2. Switch to single-step mode (`mode: "step"`), set a breakpoint (`bpx kernel32!CreateFileW`), and inspect `[rcx]`, `[rdx]`, `[r8]`, `[r9]` plus `[rsp+0x20..]` when hit via `registers` + `memory_read`.
3. Clean up with `bc *` and `thaw` or `stop` before exiting.

### C. Recording and Inspecting `.asv` Traces
- Start recording on launch with `record: "C:\\path\\trace.asv"`, or inspect existing `.asv` recordings directly in Corset's Rich File Viewer (`read_file` / JSON lines view) or `assemview --open <path>`.

## 5. Safety Rules and Windows Constraints

- Protected Windows session/kernel pseudo-processes (`System`, `csrss.exe`, `dwm.exe`, `winlogon.exe`, `wininit.exe`, `smss.exe`, `services.exe`, `lsass.exe`) and AssemView's own console chain are excluded by AssemView and return HTTP `403`.
- Inspecting elevated targets requires running elevated; kernel-wide ETW sampling (`system: true` / `--system`) requires an Administrator token and omits full register/stack dumps by design (`SampledProfile` provides `RIP`, `PID`, `TID`, and core index).
- Always close temporary headless sessions with `{"action":"stop"}` or detaching cleanly so target processes are never left frozen.
