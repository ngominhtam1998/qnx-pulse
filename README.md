# QNX-PULSE — QNX SDP 8.0 Host Developer Studio, Hardening Linter & RTOS CI Gate

[![License: MIT](https://img.shields.io/badge/License-MIT-00d4ff.svg)](LICENSE)
[![Node.js >= 20](https://img.shields.io/badge/Node.js-%3E%3D20-10b981.svg)](package.json)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0-10b981.svg)](package.json)
[![QNX SDP 8.0](https://img.shields.io/badge/Target-QNX%20SDP%208.0-00d4ff.svg)](qnx-target/qnx8_qemu_x86_64.build)

**Live Interactive Host Studio (GitHub Pages):** [https://ngominhtam1998.github.io/qnx-pulse/](https://ngominhtam1998.github.io/qnx-pulse/)  
**Hands-On 6-Step QNX 8.0 Codelab:** [`CODELAB.md`](CODELAB.md)  
**Built for QNX Global Hackathon 2026** — Track 4 (*Developer Tooling & Host Tools*) + Bonus (*Best Codelab / Tutorial*)

---

## Why QNX-PULSE?

Building safety-critical real-time systems on **QNX SDP 8.0** requires coordinating four separate low-level host/target artifacts: `mkifs` `.build` manifests, `.secpol` security policies, `tracelogger`/`traceprinter` SAT kernel traces, and `pidin threads` + `slog2info` diagnostic logs. Today, developers debug these manually across terminal dumps, often discovering **Priority Inversions**, **IPC SEND/REPLY Deadlocks**, or **root-privileged image regressions** late in integration.

**QNX-PULSE** unifies the entire QNX SDP 8.0 host verification loop into a **100% zero-dependency, isomorphic Node.js + Browser Developer Studio and fail-closed CI/CD CLI**:

1. **Multi-Core RTOS Trace & IPC Timeline (`traceprinter` Analyzer):**
   - Renders an interactive HTML5 Canvas 2D **4-core SMP CPU Scheduling Gantt** (`THRUNNING` slices) with zoom/pan, hover inspection, and red-hatched **Priority Inversion overlays**.
   - Computes exact synchronous IPC (`MSG_SENDV → MSG_RECEIVEV → MSG_REPLYV`) microsecond latencies (`p50`, `p95`, `p99`, `max WCET`, threshold breaches).
   - **SMP-Aware Priority Inversion Detector:** Distinguishes true same-core medium-priority preemption from harmless parallel execution on other cores, pinpointing `_NTO_CHF_FIXED_PRIORITY` (`--no-inherit`) and recommending `ChannelCreate(0)`.
2. **10-Rule QNX SDP 8.0 `mkifs` & `secpol` Hardening Linter:**
   - Catches 10 genuine QNX 8.0 pitfalls before flashing: spaces around `=` inside `[...]` brackets (`MKIFS-001`), unclosed `{}` blocks (`MKIFS-002`), `tracelogger` without `procnto-smp-instr` (`MKIFS-003`), services booted before `slogger2`/`waitfor /dev/slog2` (`MKIFS-004`), custom binaries packaged as `uid=0` without `secpolpush` (`MKIFS-005`), world-writable `0777` perms (`MKIFS-006`), missing `startup-x86 -D 8250` serial debug (`MKIFS-007`), duplicate target paths (`MKIFS-008`), missing `/bin/sh` or `pidin` (`MKIFS-009`), and `slogger2` without `-U` non-root drop (`MKIFS-010`).
   - Auto-generates a **least-privilege `.secpol` policy draft** and exact copyable **`qcc` / `mkifs -M` / `mkqnximage` / `qemu-system-x86_64`** commands.
3. **`pidin` Wait-For Deadlock Graph & `slog2` Critical Fault Correlator:**
   - Parses `pidin threads` into an interactive SVG **IPC Wait-For Graph** and runs DFS cycle detection to uncover circular `SEND`/`REPLY` deadlocks.
   - Parses `slog2info` severities `0..7` and automatically cross-correlates Sev 0–2 faults with `traceprinter` WCET breaches and `pidin` deadlock cycles, exporting a complete **Markdown RTOS Audit Report**.
4. **Interactive 6-Step QNX 8.0 Codelab:**
   - Walks developers step-by-step (both inside Tab 04 of the Studio and in standalone [`CODELAB.md`](CODELAB.md)) from bare QEMU `x86_64` boot → `procmgr_ability()` + `MsgSend`/`MsgReply` C service → `mkifs`/`secpol` hardening → reproducing a **4,820 µs Priority Inversion** → proving the **18 µs Priority Inheritance fix** (`99.6%` reduction).

---

## Quick Start (Zero Dependencies)

```bash
git clone https://github.com/ngominhtam1998/qnx-pulse.git
cd qnx-pulse

# 1. Run full unit & integration test suite (10/10 tests)
npm test

# 2. Launch local Host Developer Studio on http://127.0.0.1:4175
npm start
```

### CI/CD CLI Usage

Fail-closed RTOS gate for GitHub Actions / GitLab CI (exits `1` on Critical `mkifs` errors, deadlocks, priority inversions, or WCET breaches; exits `0` on `PASS`):

```bash
# Reproduce ADAS Priority-Inversion failure (4,820 us > 500 us budget -> Exit 1 FAIL)
node src/cli.js audit \
  --buildfile qnx-target/qnx8_qemu_x86_64.build \
  --trace samples/adas_brake_trace.txt \
  --pidin samples/adas_pidin.txt \
  --slog2 samples/adas_slog2.txt \
  --wcet-us 500

# Verify Priority Inheritance fix (p99 = 18 us, 0 inversions -> Exit 0 PASS + Markdown artifact)
node src/cli.js audit \
  --buildfile qnx-target/qnx8_qemu_x86_64.build \
  --trace samples/adas_fixed_trace.txt \
  --pidin samples/adas_fixed_pidin.txt \
  --slog2 samples/adas_fixed_slog2.txt \
  --wcet-us 500 \
  --out qnx_audit_report.md

# Machine-readable JSON output for CI pipelines
node src/cli.js audit \
  --buildfile qnx-target/qnx8_qemu_x86_64.build \
  --trace samples/surgical_robot_trace.txt \
  --pidin samples/surgical_pidin.txt \
  --slog2 samples/surgical_slog2.txt \
  --wcet-us 250 --json
```

---

## Building & Running the Included QNX SDP 8.0 C Target on QEMU

The repository ships a complete, compilable QNX 8.0 target stack under [`qnx-target/`](qnx-target/):

- [`qnx-target/qnx8_rt_sensor_ipc.c`](qnx-target/qnx8_rt_sensor_ipc.c) — Least-privilege ADAS IPC server/client (`procmgr_ability`, `setuid`, `ChannelCreate`, `MsgSend`/`MsgReceive`/`MsgReply`, `slog2f`)
- [`qnx-target/qnx8_qemu_x86_64.build`](qnx-target/qnx8_qemu_x86_64.build) — Hardened 4-core SMP Multiboot `mkifs` manifest (`procnto-smp-instr`, `startup-x86 -D 8250`, `slogger2 -U 21:21`, `secpolpush`)
- [`qnx-target/sensor_policy.secpol`](qnx-target/sensor_policy.secpol) — Least-privilege QNX 8.0 `secpol` specification
- [`qnx-target/Makefile`](qnx-target/Makefile) — Cross-compilation rules for QEMU `x86_64` and Raspberry Pi 5 `aarch64le`

```bash
source ~/qnx800/qnxsdp-env.sh
make -C qnx-target ARCH=x86_64 all   # Cross-compile with qcc -Vgcc_ntox86_64
make -C qnx-target ARCH=x86_64 ifs   # Build IFS with mkifs -M
make -C qnx-target ARCH=x86_64 qemu  # Launch 4-core SMP QEMU x86_64 target
```

---

## Architecture

```text
qnx-pulse/
├── index.html                      # Broadcast Dark QNX 8.0 Host Studio (works statically on GitHub Pages)
├── styles.css                      # High-contrast aerospace/automotive telemetry design system
├── CODELAB.md                      # Standalone 6-Step QNX 8.0 Tutorial (Best Codelab Bonus)
├── src/
│   ├── analyzers/
│   │   ├── mkifsAnalyzer.js        # Zero-dep 10-rule QNX 8.0 mkifs linter + secpol & QEMU command generator
│   │   └── traceAnalyzer.js        # Zero-dep traceprinter / pidin / slog2 parsers, PI & Deadlock detectors
│   ├── ui/app.js                   # Interactive Canvas 2D Gantt, Scatter, SVG Wait-For Graph & Codelab UI
│   ├── server/server.js            # Zero-dep local HTTP server (port 4175) + JSON analysis REST API
│   └── cli.js                      # Fail-closed CI/CD audit & lint CLI (--json, --out, --wcet-us)
├── qnx-target/                     # Authentic QNX SDP 8.0 C IPC service, .build, .secpol & Makefile
├── samples/                        # Authentic ADAS Bug (4,820 us), ADAS Fixed (18 us), & Surgical 1kHz Deadlock traces
└── tests/qnxPulse.test.mjs         # 10 comprehensive Node.js unit & integration tests
```

---

## License

MIT License — see [`LICENSE`](LICENSE).
