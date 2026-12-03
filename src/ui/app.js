import {
  analyzeMkifs,
  BROKEN_BUILDFILE_SAMPLE,
  HARDENED_BUILDFILE_SAMPLE
} from '../analyzers/mkifsAnalyzer.js';
import {
  analyzeTelemetry,
  generateAuditMarkdown
} from '../analyzers/traceAnalyzer.js';

const PRESETS = {
  adas_bug: {
    id: 'adas_bug',
    label: 'ADAS Brake-by-Wire (Priority-Inversion Bug)',
    wcetUs: 500,
    traceUrl: './samples/adas_brake_trace.txt',
    pidinUrl: './samples/adas_pidin.txt',
    slog2Url: './samples/adas_slog2.txt'
  },
  adas_fixed: {
    id: 'adas_fixed',
    label: 'ADAS Brake-by-Wire (Fixed: QNX Priority Inheritance)',
    wcetUs: 500,
    traceUrl: './samples/adas_fixed_trace.txt',
    pidinUrl: './samples/adas_fixed_pidin.txt',
    slog2Url: './samples/adas_fixed_slog2.txt'
  },
  surgical: {
    id: 'surgical',
    label: 'Medical Surgical Robot 1kHz (Auxiliary IPC Deadlock)',
    wcetUs: 250,
    traceUrl: './samples/surgical_robot_trace.txt',
    pidinUrl: './samples/surgical_pidin.txt',
    slog2Url: './samples/surgical_slog2.txt'
  }
};

const MKIFS_RULE_CATALOG = [
  { id: 'MKIFS-001', label: 'No spaces around "=" in [...]' },
  { id: 'MKIFS-002', label: 'Balanced { ... } blocks' },
  { id: 'MKIFS-003', label: 'procnto-smp-instr for tracelogger' },
  { id: 'MKIFS-004', label: 'slogger2 + waitfor /dev/slog2 first' },
  { id: 'MKIFS-005', label: 'Non-root uid + secpolpush policy' },
  { id: 'MKIFS-006', label: 'No world-writable 0777 perms' },
  { id: 'MKIFS-007', label: 'startup-x86 -D 8250 serial flag' },
  { id: 'MKIFS-008', label: 'Unique IFS target paths' },
  { id: 'MKIFS-009', label: 'Diagnostic /bin/sh & pidin present' },
  { id: 'MKIFS-010', label: 'slogger2 -U non-root privilege drop' }
];

const PROC_PALETTE = {
  adas_brake_ctl: '#00d4ff',
  actuator_srv: '#10b981',
  lidar_diag_bg: '#f43f5e',
  can_gateway: '#f59e0b',
  radar_fusion: '#818cf8',
  slogger2: '#64748b',
  arm_kinematics_ctl: '#00d4ff',
  servo_ethercat_srv: '#10b981',
  vision_stereo_trk: '#a78bfa',
  haptic_feedback: '#f59e0b'
};

const CODELAB_STEPS = [
  {
    id: 1,
    duration: '2 min',
    title: 'Boot QNX Everywhere 8.0 on QEMU x86_64',
    summary: 'Source your QNX SDP 8.0 environment, verify toolchain variants, and launch a 4-core SMP QEMU virtual target with serial debug output.',
    objective: 'Establish a reproducible QNX SDP 8.0 x86_64 QEMU workstation (or Raspberry Pi 5 aarch64le target) before compiling real-time IPC services.',
    insight: 'On QEMU x86_64, always pass "-D 8250" to startup-x86 inside your .build file so kernel boot messages stream cleanly to "-serial stdio".',
    snippets: [
      {
        title: '1. Source QNX SDP 8.0 Host Toolchain & Verify mkqnximage',
        code: `source ~/qnx800/qnxsdp-env.sh
qcc -V
mkqnximage --type=qemu --arch=x86_64 --build`
      },
      {
        title: '2. Launch 4-Core SMP QNX 8.0 Target in QEMU',
        code: `qemu-system-x86_64 \\
  -kernel qnx8_pulse_x86_64.ifs \\
  -serial stdio -m 512M -smp 4 -nographic`
      }
    ],
    bridge: { label: 'Inspect QEMU Build Commands in Tab 2 →', action: 'goto_mkifs_hardened' }
  },
  {
    id: 2,
    duration: '3 min',
    title: 'Build Least-Privilege QNX 8.0 Real-Time IPC Microservice',
    summary: 'Drop root privileges safely via procmgr_ability() + setuid(), open a deterministic synchronous IPC channel, and emit structured slog2f() telemetry.',
    objective: 'Implement QNX 8.0 safety-critical defense-in-depth inside qnx-target/qnx8_rt_sensor_ipc.c while keeping IPC round-trips deterministic.',
    insight: 'procmgr_ability() lets a service retain bounded PROCMGR_AID_PRIORITY while permanently denying and locking REBOOT, SPAWN_SETUID, and MEM_PHYS before calling setuid(1000).',
    snippets: [
      {
        title: 'qnx-target/qnx8_rt_sensor_ipc.c — Least-Privilege Ability Lockdown',
        code: `procmgr_ability(
    0,
    PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AOP_INHERIT_NO,
    PROCMGR_AID_PRIORITY,
    PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK,
    PROCMGR_AID_REBOOT, PROCMGR_AID_SPAWN_SETUID, PROCMGR_AID_MEM_PHYS,
    PROCMGR_AID_EOL
);
setgid(1000);
setuid(1000);`
      },
      {
        title: 'Cross-Compile for x86_64 QEMU & Raspberry Pi 5 (aarch64le)',
        code: `make -C qnx-target ARCH=x86_64 all
# Or target Raspberry Pi 5:
make -C qnx-target ARCH=aarch64le all`
      }
    ],
    bridge: { label: 'Review Generated .secpol Policy in Tab 2 →', action: 'goto_mkifs_hardened' }
  },
  {
    id: 3,
    duration: '3 min',
    title: 'Lint & Harden Your mkifs .build Manifest + secpol Policy',
    summary: 'Catch subtle QNX mkifs syntax traps, missing procnto-smp-instr instrumentation, boot ordering races, and root-owned binaries before flashing.',
    objective: 'Eliminate all 9 critical/high misconfigurations in an unhardened buildfile and verify a 100/100 hardened IFS manifest.',
    insight: 'Two classic QNX 8.0 pitfalls: (1) spaces around "=" inside [virtual = x86_64] break mkifs parsing, and (2) launching tracelogger on procnto-smp instead of procnto-smp-instr fails at runtime.',
    snippets: [
      {
        title: 'Hardened QNX 8.0 Boot & Init Script (qnx8_qemu_x86_64.build)',
        code: `[virtual=x86_64,multiboot] boot = {
    startup-x86 -D 8250
    PATH=/proc/boot:/bin:/usr/bin LD_LIBRARY_PATH=/proc/boot:/usr/lib procnto-smp-instr
}

[+script] init = {
    slogger2 -U 21:21 &
    waitfor /dev/slog2 4
    secpolpush /etc/system/config/sensor_policy.secpol
    tracelogger -n 1 -s 5 -f /tmp/adas_brake.kev &
    /usr/bin/qnx8_rt_sensor_ipc &
}`
      },
      {
        title: 'Compile IFS Image & Lint in CI',
        code: `mkifs -M qnx-target/qnx8_qemu_x86_64.build qnx8_pulse_x86_64.ifs
node src/cli.js lint --buildfile qnx-target/qnx8_qemu_x86_64.build`
      }
    ],
    bridge: { label: 'Load Broken Buildfile (9 Issues) in Linter →', action: 'goto_mkifs_broken' }
  },
  {
    id: 4,
    duration: '2 min',
    title: 'Capture Live Kernel Trace, pidin Threads & slog2 Telemetry',
    summary: 'Record QNX SAT kernel events with tracelogger, decode with traceprinter, snapshot thread blocking state with pidin, and export slog2info.',
    objective: 'Produce the exact 3 text artifacts QNX-PULSE analyzes locally in zero-dependency Node.js or directly inside the Host Studio browser.',
    insight: 'Capturing traceprinter + pidin threads + slog2info together lets QNX-PULSE correlate microsecond scheduling preemptions with IPC wait-for deadlocks and Sev 0-2 fault logs.',
    snippets: [
      {
        title: 'Capture Telemetry Directly on QNX 8.0 Target',
        code: `# 1. Start instrumented kernel event buffer (5s capture)
tracelogger -n 1 -s 5 -f /tmp/adas_brake.kev &

# 2. Trigger ADAS client burst against actuator server
/usr/bin/qnx8_rt_sensor_ipc client 41001 1 50

# 3. Export human-readable telemetry bundles
traceprinter -f /tmp/adas_brake.kev > /tmp/adas_brake_trace.txt
pidin threads > /tmp/adas_pidin.txt
slog2info > /tmp/adas_slog2.txt`
      }
    ],
    bridge: { label: 'Inspect Live pidin & slog2 Correlator in Tab 3 →', action: 'goto_correlator_bug' }
  },
  {
    id: 5,
    duration: '3 min',
    title: 'Reproduce & Diagnose the 4,820 µs Priority Inversion Bug',
    summary: 'Launch actuator_srv with --no-inherit (_NTO_CHF_FIXED_PRIORITY) and observe medium-priority lidar_diag_bg (prio 35) starving brake-by-wire (prio 58).',
    objective: 'Identify why a high-priority ADAS brake thread suffered a 9.6x WCET breach (4,820 µs vs 500 µs budget) on CPU 0.',
    insight: 'When _NTO_CHF_FIXED_PRIORITY disables QNX priority inheritance, actuator_srv stays at prio 20 during MsgReceive -> MsgReply, allowing lidar_diag_bg (prio 35) to preempt it for 4,790 µs while prio-58 adas_brake_ctl stays REPLY-blocked!',
    snippets: [
      {
        title: 'Reproduce Bug on Target (--no-inherit sets _NTO_CHF_FIXED_PRIORITY)',
        code: `# Buggy channel creation in qnx8_rt_sensor_ipc.c:
int chid = ChannelCreate(_NTO_CHF_FIXED_PRIORITY); // Disables Priority Inheritance!

# Audit the resulting trace with QNX-PULSE CLI (exits 1 -> FAIL):
node src/cli.js audit \\
  --buildfile qnx-target/qnx8_qemu_x86_64.build \\
  --trace samples/adas_brake_trace.txt \\
  --pidin samples/adas_pidin.txt \\
  --slog2 samples/adas_slog2.txt \\
  --wcet-us 500`
      }
    ],
    bridge: { label: 'Focus 4,820 µs Inversion in Gantt Timeline →', action: 'focus_adas_bug' }
  },
  {
    id: 6,
    duration: '2 min',
    title: 'Apply QNX Native Priority Inheritance (18 µs) & Automate CI Gate',
    summary: 'Switch to ChannelCreate(0) so the QNX 8.0 microkernel automatically boosts actuator_srv from prio 20 → 58, slashing max WCET by 99.6% (4,820 µs → 18 µs).',
    objective: 'Verify deterministic 18 µs p99 round-trip latency with zero breaches and wire QNX-PULSE into GitHub Actions as a fail-closed RTOS CI gate.',
    insight: 'QNX Neutrino/8.0 synchronous IPC has microkernel priority inheritance built in by default via ChannelCreate(0). During MsgReceive -> MsgReply, actuator_srv inherits prio 58, blocking lidar_diag_bg (prio 35) from preempting CPU 0.',
    snippets: [
      {
        title: '1-Line Fix in qnx8_rt_sensor_ipc.c + Verified CI Gate Pass (Exit 0)',
        code: `// Enable QNX 8.0 native microkernel priority inheritance:
int chid = ChannelCreate(0);

// Re-run QNX-PULSE CI audit & export Markdown report:
node src/cli.js audit \\
  --buildfile qnx-target/qnx8_qemu_x86_64.build \\
  --trace samples/adas_fixed_trace.txt \\
  --pidin samples/adas_fixed_pidin.txt \\
  --slog2 samples/adas_fixed_slog2.txt \\
  --wcet-us 500 --out qnx_audit_report.md`
      }
    ],
    bridge: { label: 'Verify 18 µs Fixed Trace in Timeline →', action: 'goto_adas_fixed' }
  }
];

// Global Reactive State
const state = {
  activeTab: 'trace',
  activePreset: 'adas_bug',
  wcetUs: 500,
  traceText: '',
  pidinText: '',
  slog2Text: '',
  buildText: HARDENED_BUILDFILE_SAMPLE,
  telemetry: null,
  mkifs: null,
  ganttZoom: 1,
  ganttPanPct: 0,
  scatterScale: 'linear',
  pidinFilter: 'ALL',
  slog2SevFilter: 'ALL',
  slog2Search: '',
  activeCodelabStep: 1,
  completedSteps: loadCompletedSteps(),
  ganttHitRects: [],
  scatterHitPoints: []
};

function loadCompletedSteps() {
  try {
    const raw = localStorage.getItem('qnx_pulse_codelab_v1');
    const arr = raw ? JSON.parse(raw) : [];
    return new Set(Array.isArray(arr) ? arr : []);
  } catch {
    return new Set();
  }
}

function saveCompletedSteps() {
  try {
    localStorage.setItem('qnx_pulse_codelab_v1', JSON.stringify([...state.completedSteps]));
  } catch {
    // ignore storage limits
  }
}

function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function getProcColor(proc) {
  if (PROC_PALETTE[proc]) return PROC_PALETTE[proc];
  const fallbacks = ['#38bdf8', '#34d399', '#fbbf24', '#c084fc', '#fb7185', '#2dd4bf'];
  let h = 0;
  for (let i = 0; i < proc.length; i++) h = (h * 31 + proc.charCodeAt(i)) >>> 0;
  return fallbacks[h % fallbacks.length];
}

function formatUs(us) {
  if (!Number.isFinite(us)) return '--';
  if (us >= 1000) return `${(us / 1000).toFixed(2)} ms`;
  return `${Math.round(us * 10) / 10} µs`;
}

let toastTimer = null;
function showToast(msg) {
  const el = document.getElementById('toast');
  if (!el) return;
  el.textContent = msg;
  el.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add('hidden'), 2400);
}

async function copyText(text, label = 'Copied to clipboard') {
  try {
    await navigator.clipboard.writeText(text);
    showToast(label);
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
    showToast(label);
  }
}

function downloadFile(filename, content, mime = 'text/plain;charset=utf-8') {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

// ==================== DATA LOADING & ANALYSIS ====================

async function loadPreset(presetKey, { autoFocusInversion = false } = {}) {
  const preset = PRESETS[presetKey];
  if (!preset) return;
  state.activePreset = presetKey;
  state.wcetUs = preset.wcetUs;
  document.getElementById('wcet-input').value = String(preset.wcetUs);

  document.querySelectorAll('.preset-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.preset === presetKey);
  });

  const [traceRes, pidinRes, slog2Res] = await Promise.all([
    fetch(preset.traceUrl),
    fetch(preset.pidinUrl),
    fetch(preset.slog2Url)
  ]);

  state.traceText = await traceRes.text();
  state.pidinText = await pidinRes.text();
  state.slog2Text = await slog2Res.text();

  document.getElementById('paste-trace').value = state.traceText;
  document.getElementById('paste-pidin').value = state.pidinText;
  document.getElementById('paste-slog2').value = state.slog2Text;

  state.ganttZoom = 1;
  state.ganttPanPct = 0;
  syncGanttControls();
  runAllAnalyzers();

  if (autoFocusInversion) {
    focusFirstInversion();
  }
}

function runAllAnalyzers() {
  state.mkifs = analyzeMkifs(state.buildText, { filename: 'qnx8_qemu_x86_64.build' });
  state.telemetry = analyzeTelemetry({
    traceText: state.traceText,
    pidinText: state.pidinText,
    slog2Text: state.slog2Text,
    wcetUs: state.wcetUs
  });

  renderGlobalHeader();
  renderTraceTab();
  renderMkifsTab();
  renderCorrelatorTab();
  renderCodelabBadges();
}

// ==================== HEADER & TAB SWITCHING ====================

function switchTab(tabId) {
  state.activeTab = tabId;
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    const active = btn.dataset.tab === tabId;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-selected', active ? 'true' : 'false');
  });
  document.querySelectorAll('.tab-panel').forEach((panel) => {
    panel.classList.toggle('active', panel.id === `panel-${tabId}`);
  });
  if (tabId === 'trace') {
    requestAnimationFrame(() => {
      drawGanttCanvas();
      drawScatterCanvas();
    });
  }
}

function renderGlobalHeader() {
  const t = state.telemetry;
  const m = state.mkifs;
  const gateFail = (m && m.counts.CRITICAL > 0) || (t && t.status === 'FAIL');

  const pill = document.getElementById('global-gate-pill');
  const text = document.getElementById('global-gate-text');
  pill.classList.toggle('fail', gateFail);
  pill.classList.toggle('pass', !gateFail);
  text.textContent = gateFail ? 'CI GATE: FAIL' : 'CI GATE: PASS';

  // Tab 1 badge
  const b1 = document.getElementById('tab-badge-trace');
  if (t.trace.priorityInversions.length > 0) {
    b1.className = 'tab-badge badge-red';
    b1.textContent = `${t.trace.priorityInversions.length} PI`;
  } else if (t.trace.stats.breachCount > 0) {
    b1.className = 'tab-badge badge-amber';
    b1.textContent = `${t.trace.stats.breachCount} BREACH`;
  } else {
    b1.className = 'tab-badge badge-green';
    b1.textContent = `${t.trace.stats.p99Us} µs OK`;
  }

  // Tab 2 badge
  const b2 = document.getElementById('tab-badge-mkifs');
  if (m.counts.CRITICAL > 0) {
    b2.className = 'tab-badge badge-red';
    b2.textContent = `${m.totalFindings} ISSUES`;
  } else if (m.totalFindings > 0) {
    b2.className = 'tab-badge badge-amber';
    b2.textContent = `${m.score}/100`;
  } else {
    b2.className = 'tab-badge badge-green';
    b2.textContent = `100/100`;
  }

  // Tab 3 badge
  const b3 = document.getElementById('tab-badge-correlator');
  if (t.pidin.deadlockCycles.length > 0) {
    b3.className = 'tab-badge badge-red';
    b3.textContent = `${t.pidin.deadlockCycles.length} DEADLOCK`;
  } else if (t.slog2.criticalCount > 0) {
    b3.className = 'tab-badge badge-amber';
    b3.textContent = `${t.slog2.criticalCount} CRIT`;
  } else {
    b3.className = 'tab-badge badge-green';
    b3.textContent = 'CLEAN';
  }
}

// ==================== TAB 1: TRACE & IPC TIMELINE ====================

function renderTraceTab() {
  const { trace, pidin } = state.telemetry;
  const s = trace.stats;

  // KPI cards
  const setCardAlert = (id, cls) => {
    const el = document.getElementById(id);
    if (!el) return;
    el.classList.remove('alert-red', 'alert-green', 'alert-amber');
    if (cls) el.classList.add(cls);
  };

  document.getElementById('val-max-wcet').textContent = `${s.maxUs.toLocaleString()} µs`;
  document.getElementById('meta-max-wcet').textContent = `WCET Budget: ${s.wcetUs} µs`;
  setCardAlert('kpi-max-wcet', s.maxUs > s.wcetUs ? 'alert-red' : 'alert-green');

  document.getElementById('val-p99').textContent = `${s.p99Us.toLocaleString()} µs`;
  document.getElementById('meta-p99').textContent = s.p99Us > s.wcetUs ? 'Exceeds real-time bound' : 'Within deterministic bound';

  document.getElementById('val-p50-p95').textContent = `${s.p50Us} / ${s.p95Us} µs`;
  document.getElementById('meta-mean').textContent = `Mean: ${s.meanUs} µs · Min: ${s.minUs} µs`;

  const breachVal = document.getElementById('val-breaches');
  breachVal.textContent = String(s.breachCount);
  breachVal.closest('.kpi-card').className = `kpi-card ${s.breachCount > 0 ? 'alert-red' : 'alert-green'}`;
  document.getElementById('meta-breaches').textContent = s.breachCount > 0 ? `${s.breachCount} of ${s.count} frames breached` : 'Zero threshold violations';

  const invVal = document.getElementById('val-inversions');
  invVal.textContent = String(trace.priorityInversions.length);
  invVal.closest('.kpi-card').className = `kpi-card ${trace.priorityInversions.length > 0 ? 'alert-red' : 'alert-green'}`;
  document.getElementById('meta-inversions').textContent = trace.priorityInversions.length > 0
    ? 'Unboosted server preempted'
    : 'Priority inheritance intact';

  document.getElementById('val-tx-count').textContent = String(s.count);
  document.getElementById('meta-events').textContent = `${trace.eventCount} SAT trace events · ${trace.cpuCount} SMP cores`;

  // Diagnostic Banner
  const banner = document.getElementById('trace-diagnostic-banner');
  if (trace.priorityInversions.length > 0) {
    const worst = [...trace.priorityInversions].sort((a, b) => b.inversionDelayUs - a.inversionDelayUs)[0];
    banner.className = 'diagnostic-banner danger';
    banner.innerHTML = `
      <div class="diag-body">
        <div class="diag-title">CRITICAL PRIORITY INVERSION DETECTED — IPC seq #${worst.seq} delayed ${worst.inversionDelayUs.toLocaleString()} µs (${(worst.inversionDelayUs / s.wcetUs).toFixed(1)}× WCET budget)</div>
        <div class="diag-desc">
          High-priority <code>${esc(worst.clientProc)}</code> (prio <strong>${worst.clientPrio}</strong>) blocked in <code>REPLY</code> on <code>${esc(worst.serverProc)}</code> (effective prio <strong>${worst.serverEffectivePrio}</strong>) while medium-priority <code>${esc(worst.preemptorProc)}</code> (prio <strong>${worst.preemptorPrio ?? '?'}</strong>) stole CPU 0 for <strong>${worst.preemptionUs.toLocaleString()} µs</strong>.
          <strong>Fix:</strong> Replace <code>ChannelCreate(_NTO_CHF_FIXED_PRIORITY)</code> with <code>ChannelCreate(0)</code> to restore QNX 8.0 native priority inheritance.
        </div>
      </div>
      <div class="toolbar-inline">
        <button class="btn btn-sm btn-danger" id="btn-banner-zoom-pi">Zoom to seq #${worst.seq}</button>
        <button class="btn btn-sm btn-success" id="btn-banner-load-fix">Compare 18 µs Fix →</button>
      </div>
    `;
    document.getElementById('btn-banner-zoom-pi')?.addEventListener('click', focusFirstInversion);
    document.getElementById('btn-banner-load-fix')?.addEventListener('click', () => loadPreset('adas_fixed'));
  } else if (pidin.deadlockCycles.length > 0) {
    banner.className = 'diagnostic-banner warning';
    banner.innerHTML = `
      <div class="diag-body">
        <div class="diag-title">PRIMARY 1kHz LOOP DETERMINISTIC (p99 = ${s.p99Us} µs) — AUXILIARY IPC DEADLOCK DETECTED IN pidin</div>
        <div class="diag-desc">
          Primary kinematics-to-EtherCAT control loop met the ${s.wcetUs} µs budget with 0 inversions, but <code>pidin threads</code> caught a circular SEND/REPLY deadlock: <code>${esc(pidin.deadlockCycles[0].summary)}</code>.
        </div>
      </div>
      <button class="btn btn-sm btn-danger" id="btn-banner-open-deadlock">Inspect Deadlock Graph in Tab 3 →</button>
    `;
    document.getElementById('btn-banner-open-deadlock')?.addEventListener('click', () => switchTab('correlator'));
  } else {
    banner.className = 'diagnostic-banner success';
    banner.innerHTML = `
      <div class="diag-body">
        <div class="diag-title">DETERMINISTIC RTOS VERIFIED — QNX 8.0 Priority Inheritance Active (p99 = ${s.p99Us} µs, max = ${s.maxUs} µs)</div>
        <div class="diag-desc">
          <code>ChannelCreate(0)</code> automatically elevated <code>actuator_srv</code> to client priority <strong>58</strong> on <code>MsgReceive</code>, preventing <code>lidar_diag_bg</code> (prio 35) from preempting CPU 0. Zero WCET breaches and zero priority inversions (99.6% latency reduction vs uninherited bug).
        </div>
      </div>
      <button class="btn btn-sm btn-secondary" id="btn-banner-load-bug">Compare Against 4,820 µs Bug</button>
    `;
    document.getElementById('btn-banner-load-bug')?.addEventListener('click', () => loadPreset('adas_bug', { autoFocusInversion: true }));
  }

  // Legend
  const procs = [...new Map(trace.cpuSlices.map((sl) => [sl.proc, sl.prio])).entries()];
  const legendEl = document.getElementById('gantt-legend');
  legendEl.innerHTML = procs.map(([name, prio]) => `
    <span class="legend-item">
      <span class="legend-swatch" style="background:${getProcColor(name)}"></span>
      <span>${esc(name)}</span>
      <span style="color:var(--text-muted)">(p${prio})</span>
    </span>
  `).join('') + (trace.priorityInversions.length > 0
    ? `<span class="legend-item"><span class="legend-swatch" style="background:rgba(239,68,68,0.4);border:1px solid #ef4444"></span><span style="color:#fca5a5">Priority Inversion Window</span></span>`
    : '');

  // Transactions table
  const tbody = document.getElementById('ipc-tx-tbody');
  tbody.innerHTML = trace.ipcTransactions.map((tx) => {
    const rowCls = tx.priorityInversion ? 'row-danger' : tx.breach ? 'row-warn' : '';
    const verdict = tx.priorityInversion
      ? '<span class="badge badge-red">INVERSION</span>'
      : tx.breach
        ? '<span class="badge badge-amber">BREACH</span>'
        : '<span class="badge badge-green">OK</span>';
    return `
      <tr class="${rowCls}">
        <td>#${tx.seq}</td>
        <td>${esc(tx.clientProc)} → ${esc(tx.serverProc)}</td>
        <td>${tx.clientPrio} → ${tx.serverPrio ?? '--'}</td>
        <td>${tx.dispatchUs} µs</td>
        <td>${tx.serviceUs} µs</td>
        <td><strong>${tx.rttUs.toLocaleString()} µs</strong></td>
        <td>${verdict}</td>
      </tr>
    `;
  }).join('') || '<tr><td colspan="7" style="text-align:center;color:var(--text-muted)">No synchronous COMM IPC round-trips found in trace.</td></tr>';

  // Enable/disable Focus Inversion button
  const focusBtn = document.getElementById('btn-focus-inversion');
  focusBtn.disabled = trace.priorityInversions.length === 0;
  focusBtn.style.opacity = trace.priorityInversions.length > 0 ? '1' : '0.45';

  drawGanttCanvas();
  drawScatterCanvas();
}

function syncGanttControls() {
  document.getElementById('gantt-zoom').value = String(state.ganttZoom);
  document.getElementById('gantt-zoom-val').textContent = `${state.ganttZoom.toFixed(1)}x`;
  document.getElementById('gantt-pan').value = String(Math.round(state.ganttPanPct));
}

function focusFirstInversion() {
  const { trace } = state.telemetry;
  if (!trace.priorityInversions.length) return;
  const inv = trace.priorityInversions[0];
  const fullSpan = Math.max(100, trace.maxTimeUs - trace.minTimeUs);
  const desiredSpan = Math.max(1500, (inv.blockedEndUs - inv.blockedStartUs) * 1.45);
  state.ganttZoom = Math.min(8, Math.max(1, Math.round((fullSpan / desiredSpan) * 2) / 2));
  const visSpan = fullSpan / state.ganttZoom;
  const maxOffset = Math.max(1, fullSpan - visSpan);
  const center = (inv.blockedStartUs + inv.blockedEndUs) / 2;
  const start = Math.max(trace.minTimeUs, Math.min(trace.minTimeUs + maxOffset, center - visSpan / 2));
  state.ganttPanPct = ((start - trace.minTimeUs) / maxOffset) * 100;
  syncGanttControls();
  drawGanttCanvas();
}

function drawGanttCanvas() {
  const canvas = document.getElementById('gantt-canvas');
  if (!canvas || !state.telemetry) return;
  const { trace } = state.telemetry;
  const rect = canvas.parentElement.getBoundingClientRect();
  const width = Math.max(600, Math.floor(rect.width));
  const height = 248;
  const dpr = Math.min(2, window.devicePixelRatio || 1);

  canvas.width = width * dpr;
  canvas.height = height * dpr;
  canvas.style.width = `${width}px`;
  canvas.style.height = `${height}px`;

  const ctx = canvas.getContext('2d');
  ctx.scale(dpr, dpr);

  // Background
  ctx.fillStyle = '#080d14';
  ctx.fillRect(0, 0, width, height);

  const padL = 68;
  const padR = 38;
  const padT = 26;
  const padB = 34;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;
  const cores = Math.max(4, trace.cpuCount);
  const laneH = plotH / cores;

  const fullStart = trace.minTimeUs;
  const fullSpan = Math.max(100, trace.maxTimeUs - trace.minTimeUs + 200);
  const visSpan = fullSpan / state.ganttZoom;
  const maxOffset = Math.max(0, fullSpan - visSpan);
  const viewStart = fullStart + (maxOffset * state.ganttPanPct) / 100;
  const viewEnd = viewStart + visSpan;
  const xOf = (t) => padL + ((t - viewStart) / visSpan) * plotW;

  // Grid & Time Axis
  ctx.strokeStyle = '#182538';
  ctx.lineWidth = 1;
  const ticks = 8;
  ctx.font = '11px Consolas, monospace';
  ctx.fillStyle = '#7c93b0';
  ctx.textAlign = 'center';
  for (let i = 0; i <= ticks; i++) {
    const t = viewStart + (visSpan * i) / ticks;
    const x = Math.round(xOf(t)) + 0.5;
    ctx.beginPath();
    ctx.moveTo(x, padT);
    ctx.lineTo(x, padT + plotH);
    ctx.stroke();
    ctx.fillText(formatUs(t), x, height - 11);
  }

  // Core Lanes
  for (let c = 0; c < cores; c++) {
    const y = padT + c * laneH;
    ctx.fillStyle = c % 2 === 0 ? 'rgba(18, 27, 41, 0.55)' : 'rgba(12, 19, 30, 0.45)';
    ctx.fillRect(padL, y, plotW, laneH - 2);
    ctx.strokeStyle = '#19273b';
    ctx.beginPath();
    ctx.moveTo(padL, y + laneH);
    ctx.lineTo(padL + plotW, y + laneH);
    ctx.stroke();

    ctx.fillStyle = '#9bb2cf';
    ctx.font = 'bold 11.5px Consolas, monospace';
    ctx.textAlign = 'right';
    ctx.fillText(`CPU ${c}`, padL - 10, y + laneH / 2 + 4);
  }

  // Highlight Priority Inversion Windows
  state.ganttHitRects = [];
  for (const inv of trace.priorityInversions) {
    if (inv.blockedEndUs < viewStart || inv.blockedStartUs > viewEnd) continue;
    const x1 = Math.max(padL, xOf(inv.blockedStartUs));
    const x2 = Math.min(padL + plotW, xOf(inv.blockedEndUs));
    const w = Math.max(3, x2 - x1);

    ctx.fillStyle = 'rgba(239, 68, 68, 0.16)';
    ctx.fillRect(x1, padT, w, plotH);
    ctx.strokeStyle = 'rgba(239, 68, 68, 0.8)';
    ctx.setLineDash([4, 3]);
    ctx.strokeRect(x1 + 0.5, padT + 0.5, w - 1, plotH - 1);
    ctx.setLineDash([]);

    ctx.fillStyle = '#fca5a5';
    ctx.font = 'bold 11px Consolas, monospace';
    ctx.textAlign = 'left';
    const label = `INVERSION seq#${inv.seq}: ${inv.inversionDelayUs.toLocaleString()} µs`;
    const lx = Math.min(padL + plotW - 185, x1 + 4);
    ctx.fillText(label, Math.max(padL + 4, lx), padT - 8);
  }

  // Draw CPU Scheduling Slices
  for (const sl of trace.cpuSlices) {
    if (sl.endUs < viewStart || sl.startUs > viewEnd) continue;
    const x1 = Math.max(padL, xOf(sl.startUs));
    const x2 = Math.min(padL + plotW, xOf(sl.endUs));
    const w = Math.max(3, x2 - x1);
    const y = padT + sl.cpu * laneH + 7;
    const h = laneH - 16;
    const color = getProcColor(sl.proc);

    ctx.fillStyle = color;
    ctx.globalAlpha = 0.88;
    ctx.beginPath();
    ctx.roundRect(x1, y, w, h, 3);
    ctx.fill();
    ctx.globalAlpha = 1;

    ctx.strokeStyle = 'rgba(255,255,255,0.22)';
    ctx.lineWidth = 1;
    ctx.stroke();

    if (w > 54) {
      ctx.fillStyle = '#070b11';
      ctx.font = 'bold 10.5px Consolas, monospace';
      ctx.textAlign = 'left';
      const lbl = w > 115 ? `${sl.proc} (p${sl.prio})` : sl.proc.slice(0, Math.floor(w / 7));
      ctx.fillText(lbl, x1 + 5, y + h / 2 + 3.5);
    }

    state.ganttHitRects.push({
      x: x1,
      y,
      w,
      h,
      tip: `${sl.proc} (PID ${sl.pid}, TID ${sl.tid})\nCPU ${sl.cpu} · Priority: ${sl.prio}\nWindow: ${formatUs(sl.startUs)} → ${formatUs(sl.endUs)}\nDuration: ${formatUs(sl.endUs - sl.startUs)}`
    });
  }

  // Draw IPC Markers on CPU 0 Top Rail
  for (const tx of trace.ipcTransactions) {
    if (tx.tReplyUs < viewStart || tx.tSendUs > viewEnd) continue;
    const xs = Math.max(padL, xOf(tx.tSendUs));
    const xr = Math.min(padL + plotW, xOf(tx.tReplyUs));
    const yMark = padT + (tx.sendCpu || 0) * laneH + 4;
    ctx.strokeStyle = tx.priorityInversion ? '#ef4444' : tx.breach ? '#f59e0b' : '#10b981';
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.moveTo(xs, yMark);
    ctx.lineTo(Math.max(xs + 2, xr), yMark);
    ctx.stroke();
  }
}

function drawScatterCanvas() {
  const canvas = document.getElementById('scatter-canvas');
  if (!canvas || !state.telemetry) return;
  const { trace } = state.telemetry;
  const txs = trace.ipcTransactions;
  const rect = canvas.parentElement.getBoundingClientRect();
  const width = Math.max(400, Math.floor(rect.width));
  const height = 240;
  const dpr = Math.min(2, window.devicePixelRatio || 1);

  canvas.width = width * dpr;
  canvas.height = height * dpr;
  canvas.style.width = `${width}px`;
  canvas.style.height = `${height}px`;

  const ctx = canvas.getContext('2d');
  ctx.scale(dpr, dpr);

  ctx.fillStyle = '#080d14';
  ctx.fillRect(0, 0, width, height);

  const padL = 58;
  const padR = 20;
  const padT = 22;
  const padB = 34;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const wcet = trace.stats.wcetUs;
  const maxVal = Math.max(wcet * 1.15, trace.stats.maxUs * 1.12, 100);
  const isLog = state.scatterScale === 'log';

  const yOf = (val) => {
    if (isLog) {
      const lo = Math.log10(10);
      const hi = Math.log10(Math.max(100, maxVal));
      const norm = (Math.log10(Math.max(10, val)) - lo) / (hi - lo);
      return padT + plotH - Math.max(0, Math.min(1, norm)) * plotH;
    }
    return padT + plotH - (Math.max(0, val) / maxVal) * plotH;
  };

  // Horizontal Grid
  ctx.strokeStyle = '#182538';
  ctx.lineWidth = 1;
  ctx.font = '10.5px Consolas, monospace';
  ctx.fillStyle = '#7c93b0';
  ctx.textAlign = 'right';

  const yTicks = isLog ? [10, 50, 100, 500, 1000, 5000] : [0, maxVal * 0.25, maxVal * 0.5, maxVal * 0.75, maxVal];
  for (const val of yTicks) {
    if (isLog && val > maxVal * 1.2) continue;
    const y = Math.round(yOf(val)) + 0.5;
    ctx.beginPath();
    ctx.moveTo(padL, y);
    ctx.lineTo(padL + plotW, y);
    ctx.stroke();
    ctx.fillText(`${Math.round(val)} µs`, padL - 7, y + 3.5);
  }

  // WCET Threshold Line
  const yWcet = Math.round(yOf(wcet)) + 0.5;
  ctx.strokeStyle = '#ef4444';
  ctx.lineWidth = 1.5;
  ctx.setLineDash([6, 4]);
  ctx.beginPath();
  ctx.moveTo(padL, yWcet);
  ctx.lineTo(padL + plotW, yWcet);
  ctx.stroke();
  ctx.setLineDash([]);
  ctx.fillStyle = '#fca5a5';
  ctx.font = 'bold 10.5px Consolas, monospace';
  ctx.textAlign = 'right';
  ctx.fillText(`WCET Budget: ${wcet} µs`, padL + plotW - 4, Math.max(padT + 12, yWcet - 6));

  // Plot IPC Bars + Dots
  state.scatterHitPoints = [];
  const n = Math.max(1, txs.length);
  const stepX = plotW / (n + 1);

  for (let i = 0; i < txs.length; i++) {
    const tx = txs[i];
    const x = padL + stepX * (i + 1);
    const y = yOf(tx.rttUs);
    const color = tx.priorityInversion ? '#ef4444' : tx.breach ? '#f59e0b' : '#10b981';

    // Stem bar
    ctx.strokeStyle = color;
    ctx.globalAlpha = 0.45;
    ctx.lineWidth = Math.min(18, Math.max(4, stepX * 0.35));
    ctx.beginPath();
    ctx.moveTo(x, padT + plotH);
    ctx.lineTo(x, y);
    ctx.stroke();
    ctx.globalAlpha = 1;

    // Glow & dot
    if (tx.priorityInversion || tx.breach) {
      ctx.fillStyle = 'rgba(239, 68, 68, 0.25)';
      ctx.beginPath();
      ctx.arc(x, y, 10, 0, Math.PI * 2);
      ctx.fill();
    }
    ctx.fillStyle = color;
    ctx.beginPath();
    ctx.arc(x, y, 4.5, 0, Math.PI * 2);
    ctx.fill();

    // Value label on breaches
    if (tx.breach) {
      ctx.fillStyle = '#fca5a5';
      ctx.font = 'bold 10.5px Consolas, monospace';
      ctx.textAlign = 'center';
      ctx.fillText(`${tx.rttUs.toLocaleString()}µs`, x, Math.max(padT + 10, y - 10));
    }

    // X-axis sequence label
    ctx.fillStyle = '#7c93b0';
    ctx.font = '10.5px Consolas, monospace';
    ctx.textAlign = 'center';
    ctx.fillText(`#${tx.seq}`, x, height - 11);

    state.scatterHitPoints.push({
      x,
      y,
      r: 12,
      tip: `IPC seq #${tx.seq}: ${tx.clientProc} → ${tx.serverProc}\nTotal RTT: ${tx.rttUs.toLocaleString()} µs (WCET ${wcet} µs)\nDispatch: ${tx.dispatchUs} µs · Service: ${tx.serviceUs} µs\nPrios: Client ${tx.clientPrio} → Server ${tx.serverPrio ?? '--'}\nStatus: ${tx.priorityInversion ? 'PRIORITY INVERSION' : tx.breach ? 'WCET BREACH' : 'PASS'}`
    });
  }
}

// ==================== TAB 2: MKIFS & SECPOL LINTER ====================

function updateEditorGutter() {
  const lines = state.buildText.split(/\r?\n/).length;
  const nums = [];
  for (let i = 1; i <= lines; i++) nums.push(String(i));
  document.getElementById('mkifs-gutter').textContent = nums.join('\n');
}

function renderMkifsTab() {
  const m = state.mkifs;
  updateEditorGutter();

  // Meta pills
  document.getElementById('mkifs-meta-pills').innerHTML = `
    <span class="badge badge-cyan">ARCH: ${esc(m.parsed.arch)}</span>
    <span class="badge ${m.parsed.kernel === 'procnto-smp-instr' ? 'badge-green' : 'badge-amber'}">KERNEL: ${esc(m.parsed.kernel)}</span>
    <span class="badge ${m.parsed.hasSecpolpush ? 'badge-green' : 'badge-red'}">SECPOL: ${m.parsed.hasSecpolpush ? 'ENFORCED' : 'MISSING'}</span>
  `;

  // Score ring
  const ring = document.getElementById('mkifs-score-ring');
  ring.className = `score-ring ${m.status.toLowerCase()}`;
  document.getElementById('mkifs-score-val').textContent = String(m.score);
  document.getElementById('mkifs-summary-sub').textContent =
    `${m.totalFindings} finding(s) — Critical: ${m.counts.CRITICAL}, High: ${m.counts.HIGH}, Medium: ${m.counts.MEDIUM}`;

  // 10-Rule Matrix
  const failedRules = new Set(m.findings.map((f) => f.ruleId));
  document.getElementById('mkifs-rules-matrix').innerHTML = MKIFS_RULE_CATALOG.map((r) => {
    const failed = failedRules.has(r.id);
    return `
      <div class="rule-chip ${failed ? 'fail' : 'pass'}">
        <span class="rule-id">${r.id}</span>
        <span>${esc(r.label)}</span>
      </div>
    `;
  }).join('');

  // Findings list
  const listEl = document.getElementById('mkifs-findings-list');
  if (m.findings.length === 0) {
    listEl.innerHTML = `
      <div class="finding-item PASS">
        <div class="finding-head"><span class="badge badge-green">ALL 10 CHECKS PASSED</span> Hardened QNX SDP 8.0 Buildfile Verified</div>
        <div class="finding-detail">Instrumented microkernel (<code>procnto-smp-instr</code>), QEMU serial debug (<code>-D 8250</code>), non-root <code>slogger2 -U</code>, <code>secpolpush</code>, and least-privilege file modes are properly configured.</div>
      </div>
    `;
  } else {
    listEl.innerHTML = m.findings.map((f) => {
      const bCls = f.severity === 'CRITICAL' ? 'badge-red' : f.severity === 'HIGH' ? 'badge-amber' : 'badge-cyan';
      return `
        <div class="finding-item ${f.severity}">
          <div class="finding-head">
            <span class="badge ${bCls}">${f.severity}</span>
            <span class="rule-id">${f.ruleId}</span>
            <span>Line ${f.line}: ${esc(f.title)}</span>
          </div>
          <div class="finding-detail">${esc(f.detail)}</div>
          <div class="finding-fix">Fix → ${esc(f.fix)}</div>
        </div>
      `;
    }).join('');
  }

  // Generated .secpol draft
  document.getElementById('secpol-draft-output').textContent = m.secpolDraft;

  // Host commands
  const cmdItems = [
    { label: 'SDP 8.0 ENV', cmd: m.commands.envSetup },
    { label: 'qcc COMPILE', cmd: m.commands.qcc },
    { label: 'mkifs BUILD', cmd: m.commands.mkifs },
    { label: 'mkqnximage', cmd: m.commands.mkqnximage },
    { label: 'QEMU LAUNCH', cmd: m.commands.qemu },
    { label: 'SAT CAPTURE', cmd: m.commands.capture }
  ];
  const cmdList = document.getElementById('host-commands-list');
  cmdList.innerHTML = cmdItems.map((item, idx) => `
    <div class="cmd-row">
      <span class="cmd-label">${item.label}</span>
      <code class="cmd-text">${esc(item.cmd)}</code>
      <button class="btn btn-sm btn-secondary copy-cmd-btn" data-idx="${idx}">Copy</button>
    </div>
  `).join('');
  cmdList.querySelectorAll('.copy-cmd-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const item = cmdItems[Number(btn.dataset.idx)];
      copyText(item.cmd, `Copied ${item.label} command`);
    });
  });
}

// ==================== TAB 3: PIDIN DEADLOCK & SLOG2 CORRELATOR ====================

function renderWaitForGraphSvg(pidin) {
  const container = document.getElementById('wait-graph-container');
  const badge = document.getElementById('graph-health-badge');
  const callouts = document.getElementById('deadlock-callouts');

  if (pidin.deadlockCycles.length > 0) {
    badge.className = 'badge badge-red';
    badge.textContent = `${pidin.deadlockCycles.length} DEADLOCK CYCLE`;
  } else if (pidin.inversionSuspects.length > 0) {
    badge.className = 'badge badge-amber';
    badge.textContent = `${pidin.inversionSuspects.length} INVERSION WAIT`;
  } else {
    badge.className = 'badge badge-green';
    badge.textContent = 'ACYCLIC / CLEAN';
  }

  const cyclePidSet = new Set(pidin.deadlockCycles.flatMap((c) => c.pids));
  const involvedPids = new Set();
  for (const e of pidin.waitEdges) {
    involvedPids.add(e.fromPid);
    involvedPids.add(e.toPid);
  }
  // Include running high-prio / preemptor threads so the topology is rich
  const threadsToShow = pidin.threads.filter(
    (t) => involvedPids.has(t.pid) || t.state === 'RUNNING'
  ).slice(0, 6);

  const W = 620;
  const H = 215;
  const cx = W / 2;
  const cy = H / 2;
  const rx = 206;
  const ry = 66;

  const nodePos = new Map();
  threadsToShow.forEach((th, i) => {
    const angle = (Math.PI * 2 * i) / Math.max(1, threadsToShow.length) - Math.PI / 2;
    const x = threadsToShow.length === 2 ? (i === 0 ? 155 : 425) : cx + Math.cos(angle) * rx;
    const y = threadsToShow.length === 2 ? cy : cy + Math.sin(angle) * ry;
    nodePos.set(th.pid, { x, y, th });
  });

  const edgeSvgs = pidin.waitEdges.map((e) => {
    const a = nodePos.get(e.fromPid);
    const b = nodePos.get(e.toPid);
    if (!a || !b) return '';
    const isCycle = cyclePidSet.has(e.fromPid) && cyclePidSet.has(e.toPid);
    const stroke = isCycle ? '#ef4444' : e.fromPrio > e.toPrio ? '#f59e0b' : '#00d4ff';
    const dx = b.x - a.x;
    const dy = b.y - a.y;
    const dist = Math.hypot(dx, dy) || 1;
    const nx = -dy / dist;
    const ny = dx / dist;
    const curve = isCycle ? 34 : 18;
    const mx = (a.x + b.x) / 2 + nx * curve;
    const my = (a.y + b.y) / 2 + ny * curve;
    return `
      <path d="M ${a.x} ${a.y} Q ${mx} ${my} ${b.x} ${b.y}" fill="none" stroke="${stroke}" stroke-width="${isCycle ? 2.8 : 2}" marker-end="url(#arrow-${isCycle ? 'red' : 'amber'})"/>
      <rect x="${mx - 26}" y="${my - 10}" width="52" height="17" rx="4" fill="#090f18" stroke="${stroke}" stroke-width="1"/>
      <text x="${mx}" y="${my + 2}" text-anchor="middle" fill="${stroke}" font-family="Consolas,monospace" font-size="10" font-weight="700">${esc(e.state)}</text>
    `;
  }).join('');

  const nodeSvgs = [...nodePos.values()].map(({ x, y, th }) => {
    const inCycle = cyclePidSet.has(th.pid);
    const stroke = inCycle ? '#ef4444' : th.state === 'REPLY' ? '#f59e0b' : th.state === 'RUNNING' ? '#10b981' : '#38bdf8';
    const fill = inCycle ? '#270f15' : '#0f1826';
    return `
      <g transform="translate(${x}, ${y})">
        <rect x="-92" y="-22" width="184" height="44" rx="8" fill="${fill}" stroke="${stroke}" stroke-width="${inCycle ? 2.4 : 1.5}"/>
        <text x="0" y="-4" text-anchor="middle" fill="#f1f7ff" font-family="Consolas,monospace" font-size="11" font-weight="700">${esc(th.name)}</text>
        <text x="0" y="12" text-anchor="middle" fill="#9bb2cf" font-family="Consolas,monospace" font-size="10">PID ${th.pid} · p${th.prio} · ${esc(th.state)}</text>
      </g>
    `;
  }).join('');

  container.innerHTML = `
    <svg viewBox="0 0 ${W} ${H}" role="img" aria-label="IPC Wait-For Graph">
      <defs>
        <marker id="arrow-red" viewBox="0 0 10 10" refX="26" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#ef4444"/>
        </marker>
        <marker id="arrow-amber" viewBox="0 0 10 10" refX="26" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#f59e0b"/>
        </marker>
      </defs>
      ${edgeSvgs}
      ${nodeSvgs}
    </svg>
  `;

  // Deadlock & Suspect callouts
  const blocks = [];
  for (const c of pidin.deadlockCycles) {
    blocks.push(`
      <div class="finding-item CRITICAL">
        <div class="finding-head"><span class="badge badge-red">DEADLOCK CYCLE</span> Circular Synchronous IPC Blocking Detected</div>
        <div class="finding-fix">${esc(c.summary)}</div>
        <div class="finding-detail">Break mutual synchronous <code>MsgSend</code> cycles by converting one direction to an asynchronous QNX Pulse (<code>MsgSendPulse</code>) or enforcing strict client→server hierarchy.</div>
      </div>
    `);
  }
  for (const s of pidin.inversionSuspects) {
    blocks.push(`
      <div class="finding-item HIGH">
        <div class="finding-head"><span class="badge badge-amber">INVERSION SUSPECT</span> ${esc(s.clientName)} (p${s.clientPrio}) blocked on ${esc(s.serverName)} (p${s.serverPrio})</div>
        <div class="finding-detail">${esc(s.note)} Verify server channel uses <code>ChannelCreate(0)</code>.</div>
      </div>
    `);
  }
  if (!blocks.length) {
    blocks.push(`
      <div class="finding-item PASS">
        <div class="finding-head"><span class="badge badge-green">WAIT-FOR GRAPH HEALTHY</span> Zero IPC Deadlock Cycles &amp; Zero Uninherited Blockers</div>
      </div>
    `);
  }
  callouts.innerHTML = blocks.join('');
}

function renderCorrelatorTab() {
  const { pidin, slog2, correlations } = state.telemetry;

  document.getElementById('val-pidin-threads').textContent = String(pidin.threadCount);

  const dlEl = document.getElementById('val-deadlocks');
  dlEl.textContent = String(pidin.deadlockCycles.length);
  dlEl.closest('.kpi-card').className = `kpi-card ${pidin.deadlockCycles.length > 0 ? 'alert-red' : 'alert-green'}`;
  document.getElementById('meta-deadlocks').textContent = pidin.deadlockCycles.length > 0 ? 'Circular SEND/REPLY fault' : 'Acyclic IPC topology';

  const suspEl = document.getElementById('val-pidin-suspects');
  suspEl.textContent = String(pidin.inversionSuspects.length);
  suspEl.closest('.kpi-card').className = `kpi-card ${pidin.inversionSuspects.length > 0 ? 'alert-amber' : 'alert-green'}`;

  const critEl = document.getElementById('val-slog2-crit');
  critEl.textContent = String(slog2.criticalCount);
  critEl.closest('.kpi-card').className = `kpi-card ${slog2.criticalCount > 0 ? 'alert-red' : 'alert-green'}`;

  renderWaitForGraphSvg(pidin);

  // pidin table (sort deadlocked & blocked threads first so critical blockers are immediately visible)
  const cyclePids = new Set(pidin.deadlockCycles.flatMap((c) => c.pids));
  const filteredThreads = pidin.threads
    .filter((th) => {
      if (state.pidinFilter === 'BLOCKED') return Boolean(th.blockedPid);
      if (state.pidinFilter === 'RUNNING') return th.state === 'RUNNING';
      return true;
    })
    .sort((a, b) => {
      const rank = (th) => (cyclePids.has(th.pid) ? 0 : th.blockedPid ? 1 : th.state === 'RUNNING' ? 2 : 3);
      return (rank(a) - rank(b)) || (b.prio - a.prio);
    });

  document.getElementById('pidin-tbody').innerHTML = filteredThreads.map((th) => {
    const inCycle = cyclePids.has(th.pid);
    const rowCls = inCycle ? 'row-danger' : th.blockedPid ? 'row-warn' : '';
    const stateBadge = inCycle
      ? `<span class="badge badge-red">${esc(th.state)}</span>`
      : th.state === 'RUNNING'
        ? `<span class="badge badge-green">${esc(th.state)}</span>`
        : th.blockedPid
          ? `<span class="badge badge-amber">${esc(th.state)}</span>`
          : `<span class="badge badge-cyan">${esc(th.state)}</span>`;
    return `
      <tr class="${rowCls}">
        <td>${th.pid}</td>
        <td>${th.tid}</td>
        <td><strong>${esc(th.name)}</strong></td>
        <td>${th.prio}${esc(th.schedPolicy)}</td>
        <td>${stateBadge}</td>
        <td>${th.blockedPid ? `PID ${th.blockedPid}` : '—'}</td>
        <td>${th.cpuPct.toFixed(1)}%</td>
      </tr>
    `;
  }).join('') || '<tr><td colspan="7" style="text-align:center;color:var(--text-muted)">No threads match current filter.</td></tr>';

  // Correlated fault cards
  const corrEl = document.getElementById('slog2-correlations');
  if (correlations.length > 0) {
    corrEl.innerHTML = correlations.map((c) => `
      <div class="finding-item ${c.severity === 'CRITICAL' ? 'CRITICAL' : 'HIGH'}">
        <div class="finding-head"><span class="badge ${c.severity === 'CRITICAL' ? 'badge-red' : 'badge-amber'}">${esc(c.type)}</span> Line ${c.slog2Line}</div>
        <div class="finding-detail">${esc(c.summary)}</div>
      </div>
    `).join('');
  } else {
    corrEl.innerHTML = `
      <div class="finding-item PASS">
        <div class="finding-head"><span class="badge badge-green">ZERO CRITICAL SLOG2 FAULTS</span> No Sev 0–2 errors logged on target</div>
      </div>
    `;
  }

  // slog2 table
  const q = state.slog2Search.trim().toLowerCase();
  const filteredSlog = slog2.entries.filter((e) => {
    if (state.slog2SevFilter === 'CRIT' && e.severity > 2) return false;
    if (state.slog2SevFilter === 'WARN' && e.severity !== 3) return false;
    if (state.slog2SevFilter === 'INFO' && e.severity < 4) return false;
    if (q && !`${e.subsystem} ${e.message} ${e.bufId} ${e.severityName}`.toLowerCase().includes(q)) return false;
    return true;
  });

  document.getElementById('slog2-tbody').innerHTML = filteredSlog.map((e) => {
    const rowCls = e.severity <= 2 ? 'row-danger' : e.severity === 3 ? 'row-warn' : '';
    const sevCls = e.severity <= 2 ? 'badge-red' : e.severity === 3 ? 'badge-amber' : 'badge-cyan';
    return `
      <tr class="${rowCls}">
        <td style="white-space:nowrap">${esc(e.timestamp)}</td>
        <td>${e.bufId}.${e.instId}</td>
        <td>${esc(e.subsystem)}</td>
        <td><span class="badge ${sevCls}">${e.severity} ${esc(e.severityName)}</span></td>
        <td>${esc(e.message)}</td>
      </tr>
    `;
  }).join('') || '<tr><td colspan="5" style="text-align:center;color:var(--text-muted)">No slog2 entries match filter.</td></tr>';

  // Live Markdown Report preview
  const md = generateAuditMarkdown({
    mkifsResult: state.mkifs,
    telemetryResult: state.telemetry,
    targetName: PRESETS[state.activePreset]?.label || 'Custom QNX 8.0 Target'
  });
  document.getElementById('markdown-report-preview').textContent = md;
}

// ==================== TAB 4: INTERACTIVE 6-STEP CODELAB ====================

function renderCodelabBadges() {
  const done = state.completedSteps.size;
  const total = CODELAB_STEPS.length;
  document.getElementById('tab-badge-codelab').textContent = `${done}/${total}`;
  document.getElementById('codelab-progress-label').textContent = `${done} / ${total} Steps Completed`;
  document.getElementById('codelab-progress-fill').style.width = `${Math.round((done / total) * 100)}%`;
}

function runCodelabBridge(action) {
  if (action === 'goto_mkifs_hardened') {
    state.buildText = HARDENED_BUILDFILE_SAMPLE;
    document.getElementById('mkifs-editor').value = state.buildText;
    runAllAnalyzers();
    switchTab('mkifs');
  } else if (action === 'goto_mkifs_broken') {
    state.buildText = BROKEN_BUILDFILE_SAMPLE;
    document.getElementById('mkifs-editor').value = state.buildText;
    runAllAnalyzers();
    switchTab('mkifs');
  } else if (action === 'goto_correlator_bug') {
    loadPreset('adas_bug').then(() => switchTab('correlator'));
  } else if (action === 'focus_adas_bug') {
    switchTab('trace');
    loadPreset('adas_bug', { autoFocusInversion: true });
  } else if (action === 'goto_adas_fixed') {
    switchTab('trace');
    loadPreset('adas_fixed');
  }
}

function renderCodelab() {
  renderCodelabBadges();

  const sidebar = document.getElementById('codelab-step-list');
  sidebar.innerHTML = CODELAB_STEPS.map((st) => {
    const active = st.id === state.activeCodelabStep;
    const completed = state.completedSteps.has(st.id);
    return `
      <button class="step-nav-card ${active ? 'active' : ''} ${completed ? 'completed' : ''}" data-step="${st.id}">
        <span class="step-circle">${completed ? '✓' : st.id}</span>
        <div>
          <div class="step-nav-title">${esc(st.title)}</div>
          <div class="step-nav-meta">Step ${st.id} of 6 · ${st.duration}</div>
        </div>
      </button>
    `;
  }).join('');

  sidebar.querySelectorAll('.step-nav-card').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.activeCodelabStep = Number(btn.dataset.step);
      renderCodelab();
    });
  });

  const step = CODELAB_STEPS.find((s) => s.id === state.activeCodelabStep) || CODELAB_STEPS[0];
  const isDone = state.completedSteps.has(step.id);

  const detail = document.getElementById('codelab-step-detail');
  detail.innerHTML = `
    <div class="codelab-step-head">
      <div>
        <span class="badge badge-cyan">STEP ${step.id} OF 6 · ${step.duration}</span>
        ${isDone ? '<span class="badge badge-green">COMPLETED</span>' : ''}
        <h3>${esc(step.title)}</h3>
      </div>
      ${step.bridge ? `<button class="btn btn-sm btn-accent" id="btn-codelab-bridge">${esc(step.bridge.label)}</button>` : ''}
    </div>
    <p style="margin:0;color:#d6e4f7">${esc(step.summary)}</p>
    <div class="codelab-callout">
      <strong>QNX 8.0 Engineering Insight:</strong> ${esc(step.insight)}
    </div>
    ${step.snippets.map((sn, i) => `
      <div class="snippet-card">
        <div class="snippet-bar">
          <span>${esc(sn.title)}</span>
          <button class="btn btn-sm btn-secondary copy-snippet-btn" data-idx="${i}">Copy Snippet</button>
        </div>
        <pre>${esc(sn.code)}</pre>
      </div>
    `).join('')}
    <div class="codelab-actions-bar">
      <button class="btn btn-sm btn-secondary" id="btn-step-prev" ${step.id === 1 ? 'disabled' : ''}>← Previous Step</button>
      <div class="toolbar-inline">
        <button class="btn btn-sm ${isDone ? 'btn-secondary' : 'btn-success'}" id="btn-step-toggle">
          ${isDone ? 'Completed ✓ (Undo)' : 'Mark Step Complete ✓'}
        </button>
        ${step.id < CODELAB_STEPS.length ? '<button class="btn btn-sm btn-primary" id="btn-step-next">Complete &amp; Next →</button>' : ''}
      </div>
    </div>
  `;

  detail.querySelectorAll('.copy-snippet-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const sn = step.snippets[Number(btn.dataset.idx)];
      copyText(sn.code, 'Copied QNX 8.0 code snippet');
    });
  });

  document.getElementById('btn-codelab-bridge')?.addEventListener('click', () => {
    runCodelabBridge(step.bridge.action);
  });

  document.getElementById('btn-step-prev')?.addEventListener('click', () => {
    if (step.id > 1) {
      state.activeCodelabStep = step.id - 1;
      renderCodelab();
    }
  });

  document.getElementById('btn-step-toggle')?.addEventListener('click', () => {
    if (state.completedSteps.has(step.id)) state.completedSteps.delete(step.id);
    else state.completedSteps.add(step.id);
    saveCompletedSteps();
    renderCodelab();
  });

  document.getElementById('btn-step-next')?.addEventListener('click', () => {
    state.completedSteps.add(step.id);
    saveCompletedSteps();
    state.activeCodelabStep = Math.min(CODELAB_STEPS.length, step.id + 1);
    renderCodelab();
  });
}

// ==================== CANVAS INTERACTION TOOLTIPS ====================

function attachCanvasTooltips() {
  const ganttCanvas = document.getElementById('gantt-canvas');
  const ganttTip = document.getElementById('gantt-tooltip');
  ganttCanvas.addEventListener('mousemove', (e) => {
    const r = ganttCanvas.getBoundingClientRect();
    const mx = e.clientX - r.left;
    const my = e.clientY - r.top;
    const hit = state.ganttHitRects.find((b) => mx >= b.x && mx <= b.x + b.w && my >= b.y && my <= b.y + b.h);
    if (hit) {
      ganttTip.textContent = hit.tip;
      ganttTip.style.left = `${Math.min(r.width - 240, mx + 12)}px`;
      ganttTip.style.top = `${Math.max(8, my - 12)}px`;
      ganttTip.classList.remove('hidden');
    } else {
      ganttTip.classList.add('hidden');
    }
  });
  ganttCanvas.addEventListener('mouseleave', () => ganttTip.classList.add('hidden'));

  const scatterCanvas = document.getElementById('scatter-canvas');
  const scatterTip = document.getElementById('scatter-tooltip');
  scatterCanvas.addEventListener('mousemove', (e) => {
    const r = scatterCanvas.getBoundingClientRect();
    const mx = e.clientX - r.left;
    const my = e.clientY - r.top;
    const hit = state.scatterHitPoints.find((pt) => Math.hypot(mx - pt.x, my - pt.y) <= pt.r);
    if (hit) {
      scatterTip.textContent = hit.tip;
      scatterTip.style.left = `${Math.min(r.width - 250, mx + 12)}px`;
      scatterTip.style.top = `${Math.max(8, my - 12)}px`;
      scatterTip.classList.remove('hidden');
    } else {
      scatterTip.classList.add('hidden');
    }
  });
  scatterCanvas.addEventListener('mouseleave', () => scatterTip.classList.add('hidden'));
}

// ==================== WIRE ALL EVENTS & BOOTSTRAP ====================

function wireEvents() {
  // Tabs
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  // Preset buttons
  document.querySelectorAll('.preset-btn').forEach((btn) => {
    btn.addEventListener('click', () => loadPreset(btn.dataset.preset));
  });

  // Global WCET threshold
  document.getElementById('wcet-input').addEventListener('input', (e) => {
    const val = Number(e.target.value);
    if (Number.isFinite(val) && val >= 10) {
      state.wcetUs = val;
      runAllAnalyzers();
    }
  });

  // Export Markdown Report
  const exportMd = () => {
    const md = generateAuditMarkdown({
      mkifsResult: state.mkifs,
      telemetryResult: state.telemetry,
      targetName: PRESETS[state.activePreset]?.label || 'Custom QNX 8.0 Target'
    });
    downloadFile('qnx_pulse_audit_report.md', md, 'text/markdown;charset=utf-8');
    showToast('Downloaded qnx_pulse_audit_report.md');
  };
  document.getElementById('btn-export-md').addEventListener('click', exportMd);
  document.getElementById('btn-download-md-tab3').addEventListener('click', exportMd);
  document.getElementById('btn-copy-md').addEventListener('click', () => {
    copyText(document.getElementById('markdown-report-preview').textContent, 'Copied Markdown Audit Report');
  });

  // Gantt Controls
  document.getElementById('gantt-zoom').addEventListener('input', (e) => {
    state.ganttZoom = Number(e.target.value);
    document.getElementById('gantt-zoom-val').textContent = `${state.ganttZoom.toFixed(1)}x`;
    drawGanttCanvas();
  });
  document.getElementById('gantt-pan').addEventListener('input', (e) => {
    state.ganttPanPct = Number(e.target.value);
    drawGanttCanvas();
  });
  document.getElementById('btn-focus-inversion').addEventListener('click', focusFirstInversion);
  document.getElementById('btn-reset-gantt').addEventListener('click', () => {
    state.ganttZoom = 1;
    state.ganttPanPct = 0;
    syncGanttControls();
    drawGanttCanvas();
  });

  // Scatter Scale
  document.getElementById('btn-scale-linear').addEventListener('click', () => {
    state.scatterScale = 'linear';
    document.getElementById('btn-scale-linear').classList.add('active');
    document.getElementById('btn-scale-log').classList.remove('active');
    drawScatterCanvas();
  });
  document.getElementById('btn-scale-log').addEventListener('click', () => {
    state.scatterScale = 'log';
    document.getElementById('btn-scale-log').classList.add('active');
    document.getElementById('btn-scale-linear').classList.remove('active');
    drawScatterCanvas();
  });

  // Custom Telemetry Import Drawer
  document.getElementById('btn-toggle-import').addEventListener('click', () => {
    document.getElementById('custom-import-drawer').classList.toggle('hidden');
  });

  const bindFileRead = (inputId, textareaId) => {
    document.getElementById(inputId).addEventListener('change', async (e) => {
      const file = e.target.files?.[0];
      if (!file) return;
      document.getElementById(textareaId).value = await file.text();
      showToast(`Loaded ${file.name}`);
    });
  };
  bindFileRead('file-trace', 'paste-trace');
  bindFileRead('file-pidin', 'paste-pidin');
  bindFileRead('file-slog2', 'paste-slog2');

  document.getElementById('btn-apply-custom').addEventListener('click', () => {
    state.traceText = document.getElementById('paste-trace').value;
    state.pidinText = document.getElementById('paste-pidin').value;
    state.slog2Text = document.getElementById('paste-slog2').value;
    document.querySelectorAll('.preset-btn').forEach((b) => b.classList.remove('active'));
    runAllAnalyzers();
    showToast('Analyzed custom QNX 8.0 telemetry');
  });

  // Tab 2: mkifs Editor
  const editor = document.getElementById('mkifs-editor');
  editor.value = state.buildText;
  editor.addEventListener('input', () => {
    state.buildText = editor.value;
    runAllAnalyzers();
  });
  editor.addEventListener('scroll', () => {
    document.getElementById('mkifs-gutter').scrollTop = editor.scrollTop;
  });

  document.getElementById('btn-load-broken-build').addEventListener('click', () => {
    state.buildText = BROKEN_BUILDFILE_SAMPLE;
    editor.value = state.buildText;
    runAllAnalyzers();
    showToast('Loaded broken buildfile (9 QNX 8.0 issues)');
  });
  document.getElementById('btn-load-hardened-build').addEventListener('click', () => {
    state.buildText = HARDENED_BUILDFILE_SAMPLE;
    editor.value = state.buildText;
    runAllAnalyzers();
    showToast('Loaded hardened QNX 8.0 buildfile (100/100)');
  });
  document.getElementById('file-build').addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    state.buildText = await file.text();
    editor.value = state.buildText;
    runAllAnalyzers();
    showToast(`Linted ${file.name}`);
  });
  document.getElementById('btn-copy-secpol').addEventListener('click', () => {
    copyText(state.mkifs.secpolDraft, 'Copied .secpol policy draft');
  });
  document.getElementById('btn-download-secpol').addEventListener('click', () => {
    downloadFile('sensor_policy.secpol.cfg', state.mkifs.secpolDraft);
    showToast('Downloaded sensor_policy.secpol.cfg');
  });

  // Tab 3 Filters
  document.querySelectorAll('#pidin-state-filters .pill-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.pidinFilter = btn.dataset.state;
      document.querySelectorAll('#pidin-state-filters .pill-btn').forEach((b) => b.classList.toggle('active', b === btn));
      renderCorrelatorTab();
    });
  });
  document.querySelectorAll('#slog2-sev-filters .pill-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.slog2SevFilter = btn.dataset.sev;
      document.querySelectorAll('#slog2-sev-filters .pill-btn').forEach((b) => b.classList.toggle('active', b === btn));
      renderCorrelatorTab();
    });
  });
  document.getElementById('slog2-search').addEventListener('input', (e) => {
    state.slog2Search = e.target.value;
    renderCorrelatorTab();
  });

  // Tab 4 Reset Codelab
  document.getElementById('btn-reset-codelab').addEventListener('click', () => {
    state.completedSteps.clear();
    saveCompletedSteps();
    state.activeCodelabStep = 1;
    renderCodelab();
    showToast('Codelab progress reset');
  });

  attachCanvasTooltips();
  window.addEventListener('resize', () => {
    if (state.activeTab === 'trace') {
      drawGanttCanvas();
      drawScatterCanvas();
    }
  });
}

async function init() {
  wireEvents();
  renderCodelab();
  await loadPreset('adas_bug');
}

init();
