import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  analyzeMkifs,
  BROKEN_BUILDFILE_SAMPLE
} from '../src/analyzers/mkifsAnalyzer.js';
import {
  parseTraceprinter,
  parsePidin,
  parseSlog2,
  analyzeTelemetry,
  generateAuditMarkdown
} from '../src/analyzers/traceAnalyzer.js';
import { createServer } from '../src/server/server.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

const readProjectFile = (rel) => fs.readFileSync(path.join(ROOT, rel), 'utf8');

test('1. mkifsAnalyzer passes hardened qnx-target/qnx8_qemu_x86_64.build with 100/100 and generates secpol + host commands', () => {
  const buildContent = readProjectFile('qnx-target/qnx8_qemu_x86_64.build');
  const res = analyzeMkifs(buildContent, { filename: 'qnx8_qemu_x86_64.build' });

  assert.equal(res.status, 'PASS');
  assert.equal(res.score, 100);
  assert.equal(res.counts.CRITICAL, 0);
  assert.equal(res.counts.HIGH, 0);
  assert.equal(res.counts.MEDIUM, 0);
  assert.equal(res.parsed.kernel, 'procnto-smp-instr');
  assert.equal(res.parsed.arch, 'x86_64');
  assert.equal(res.parsed.hasSerialDebug, true);
  assert.match(res.secpolDraft, /ability nonroot\/priority:10-63;/);
  assert.match(res.commands.mkifs, /mkifs -M qnx8_qemu_x86_64\.build/);
  assert.match(res.commands.mkqnximage, /mkqnximage --type=qemu --arch=x86_64/);
  assert.match(res.commands.qemu, /qemu-system-x86_64 -kernel/);
});

test('2. mkifsAnalyzer catches all broken buildfile rules including bracket spaces, non-instr kernel, root svc, 0777, dupes & unclosed brace', () => {
  const res = analyzeMkifs(BROKEN_BUILDFILE_SAMPLE);
  const rules = new Set(res.findings.map((f) => f.ruleId));

  assert.equal(res.status, 'FAIL');
  assert.ok(res.counts.CRITICAL >= 2, 'Expected >=2 CRITICAL findings');
  assert.ok(rules.has('MKIFS-001'), 'Should detect spaces around "=" inside [...]');
  assert.ok(rules.has('MKIFS-003'), 'Should detect tracelogger without procnto-smp-instr');
  assert.ok(rules.has('MKIFS-004'), 'Should detect service started before slogger2');
  assert.ok(rules.has('MKIFS-005'), 'Should detect custom service as uid=0 without secpolpush');
  assert.ok(rules.has('MKIFS-006'), 'Should detect world-writable perms=0777');
  assert.ok(rules.has('MKIFS-007'), 'Should detect missing startup-x86 -D 8250');
  assert.ok(rules.has('MKIFS-008'), 'Should detect duplicate target IFS path');
  assert.ok(rules.has('MKIFS-009'), 'Should detect missing /bin/sh or pidin');
  assert.ok(rules.has('MKIFS-010'), 'Should detect slogger2 without -U drop');

  // Also check unclosed brace MKIFS-002 explicitly
  const unclosed = analyzeMkifs('[virtual=x86_64,multiboot] boot = {\n  startup-x86 -D 8250\n  procnto-smp-instr\n');
  assert.ok(unclosed.findings.some((f) => f.ruleId === 'MKIFS-002' && f.severity === 'CRITICAL'));
});

test('3. traceAnalyzer computes exact ADAS IPC WCET stats and detects 4,820 us SMP Priority Inversion without cross-core false positives', () => {
  const traceText = readProjectFile('samples/adas_brake_trace.txt');
  const res = parseTraceprinter(traceText, { wcetUs: 500 });

  assert.equal(res.stats.count, 12);
  assert.equal(res.stats.maxUs, 4820);
  assert.equal(res.stats.p99Us, 4820);
  assert.equal(res.stats.breachCount, 2);
  assert.equal(res.priorityInversions.length, 2, 'Only CPU:00 preempted seq:4 and seq:7 should be flagged');

  const inv4 = res.priorityInversions.find((i) => i.seq === 4);
  assert.ok(inv4);
  assert.equal(inv4.clientProc, 'adas_brake_ctl');
  assert.equal(inv4.clientPrio, 58);
  assert.equal(inv4.serverProc, 'actuator_srv');
  assert.equal(inv4.serverEffectivePrio, 20);
  assert.equal(inv4.preemptorProc, 'lidar_diag_bg');
  assert.equal(inv4.preemptorPrio, 35);
  assert.equal(inv4.inversionDelayUs, 4820);
  assert.match(inv4.remediation, /ChannelCreate\(0\)/);
});

test('4. traceAnalyzer verifies QNX Priority Inheritance fix drops p99/max latency from 4,820 us to 18 us with 0 inversions', () => {
  const traceText = readProjectFile('samples/adas_fixed_trace.txt');
  const pidinText = readProjectFile('samples/adas_fixed_pidin.txt');
  const slog2Text = readProjectFile('samples/adas_fixed_slog2.txt');

  const res = analyzeTelemetry({ traceText, pidinText, slog2Text, wcetUs: 500 });
  assert.equal(res.status, 'PASS');
  assert.equal(res.score, 100);
  assert.equal(res.trace.stats.count, 12);
  assert.equal(res.trace.stats.p99Us, 18);
  assert.equal(res.trace.stats.maxUs, 18);
  assert.equal(res.trace.stats.breachCount, 0);
  assert.equal(res.trace.priorityInversions.length, 0);
  assert.equal(res.pidin.deadlockCycles.length, 0);
  assert.equal(res.slog2.criticalCount, 0);
});

test('5. pidin Deadlock Cycle Finder detects 2-node surgical deadlock and 3-node ring deadlock', () => {
  const surgicalPidin = readProjectFile('samples/surgical_pidin.txt');
  const res = parsePidin(surgicalPidin);

  assert.equal(res.threadCount, 8);
  assert.equal(res.deadlockCycles.length, 1);
  assert.deepEqual(res.deadlockCycles[0].pids, [52010, 52011]);
  assert.match(res.deadlockCycles[0].summary, /force_cal_daemon\(52010\)/);
  assert.match(res.deadlockCycles[0].summary, /safety_watchdog\(52011\)/);

  // Synthetic 3-node SEND/REPLY ring
  const ringText = [
    'PID TID NAME PRIO STATE BLOCKED CPU%',
    '100 1 svc_a 40r REPLY 200 0.0%',
    '200 1 svc_b 40r SEND 300 0.0%',
    '300 1 svc_c 40r REPLY 100 0.0%'
  ].join('\n');
  const ring = parsePidin(ringText);
  assert.equal(ring.deadlockCycles.length, 1);
  assert.deepEqual(ring.deadlockCycles[0].pids, [100, 200, 300]);
});

test('6. slog2info parser classifies Sev 0-7 and correlates faults with IPC WCET breaches and deadlocks', () => {
  const adasAudit = analyzeTelemetry({
    traceText: readProjectFile('samples/adas_brake_trace.txt'),
    pidinText: readProjectFile('samples/adas_pidin.txt'),
    slog2Text: readProjectFile('samples/adas_slog2.txt'),
    wcetUs: 500
  });
  assert.equal(adasAudit.slog2.criticalCount, 3);
  assert.ok(adasAudit.correlations.some((c) => c.type === 'WCET_CORRELATION' && c.seq === 4));

  const surgicalAudit = analyzeTelemetry({
    traceText: readProjectFile('samples/surgical_robot_trace.txt'),
    pidinText: readProjectFile('samples/surgical_pidin.txt'),
    slog2Text: readProjectFile('samples/surgical_slog2.txt'),
    wcetUs: 250
  });
  assert.equal(surgicalAudit.status, 'FAIL');
  assert.equal(surgicalAudit.slog2.criticalCount, 1);
  assert.ok(surgicalAudit.correlations.some((c) => c.type === 'DEADLOCK_CORRELATION'));
});

test('7. generateAuditMarkdown produces structured RTOS audit report with metrics and remediation', () => {
  const mkifsResult = analyzeMkifs(readProjectFile('qnx-target/qnx8_qemu_x86_64.build'));
  const telemetryResult = analyzeTelemetry({
    traceText: readProjectFile('samples/adas_brake_trace.txt'),
    pidinText: readProjectFile('samples/adas_pidin.txt'),
    slog2Text: readProjectFile('samples/adas_slog2.txt'),
    wcetUs: 500
  });
  const md = generateAuditMarkdown({ mkifsResult, telemetryResult, targetName: 'ADAS-QEMU' });
  assert.match(md, /# QNX-PULSE RTOS Verification & Hardening Audit Report/);
  assert.match(md, /4820 us/);
  assert.match(md, /ChannelCreate\(0\)/);
  assert.match(md, /procnto-smp-instr/);
});

test('8. CLI audit returns exit code 1 on ADAS bug, exit code 0 on ADAS fixed, valid --json and --out report', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qnx-pulse-test-'));
  const outMd = path.join(tmpDir, 'audit.md');

  const bugRun = spawnSync(
    process.execPath,
    [
      'src/cli.js', 'audit',
      '--buildfile', 'qnx-target/qnx8_qemu_x86_64.build',
      '--trace', 'samples/adas_brake_trace.txt',
      '--pidin', 'samples/adas_pidin.txt',
      '--slog2', 'samples/adas_slog2.txt',
      '--wcet-us', '500',
      '--json',
      '--out', outMd
    ],
    { cwd: ROOT, encoding: 'utf8' }
  );
  assert.equal(bugRun.status, 1);
  const bugJson = JSON.parse(bugRun.stdout);
  assert.equal(bugJson.gate, 'FAIL');
  assert.equal(bugJson.failures.priorityInversions, 2);
  assert.equal(bugJson.failures.wcetBreaches, 2);
  assert.ok(fs.existsSync(outMd));
  assert.match(fs.readFileSync(outMd, 'utf8'), /Overall CI Gate:\*\* \*\*FAIL\*\*/);

  const fixRun = spawnSync(
    process.execPath,
    [
      'src/cli.js', 'audit',
      '--buildfile', 'qnx-target/qnx8_qemu_x86_64.build',
      '--trace', 'samples/adas_fixed_trace.txt',
      '--pidin', 'samples/adas_fixed_pidin.txt',
      '--slog2', 'samples/adas_fixed_slog2.txt',
      '--wcet-us', '500',
      '--json'
    ],
    { cwd: ROOT, encoding: 'utf8' }
  );
  assert.equal(fixRun.status, 0);
  const fixJson = JSON.parse(fixRun.stdout);
  assert.equal(fixJson.gate, 'PASS');
  assert.equal(fixJson.telemetry.stats.p99Us, 18);

  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('9. QNX 8.0 C target source & secpol policy contain required QNX Neutrino APIs', () => {
  const cSrc = readProjectFile('qnx-target/qnx8_rt_sensor_ipc.c');
  const secpol = readProjectFile('qnx-target/sensor_policy.secpol');

  for (const api of ['procmgr_ability', 'ChannelCreate', 'MsgReceive', 'MsgSend', 'MsgReply', 'slog2f', '_NTO_CHF_FIXED_PRIORITY']) {
    assert.ok(cSrc.includes(api), `Missing QNX 8.0 API ${api} in qnx8_rt_sensor_ipc.c`);
  }
  assert.match(secpol, /type actuator_t/);
  assert.match(secpol, /connect_attach actuator_t;/);
});

test('10. Local HTTP Studio server responds to /api/health, /api/analyze/mkifs, and static index.html', async () => {
  const server = createServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    const healthRes = await fetch(`${base}/api/health`);
    assert.equal(healthRes.status, 200);
    const health = await healthRes.json();
    assert.equal(health.ok, true);
    assert.equal(health.service, 'qnx-pulse');

    const indexRes = await fetch(`${base}/`);
    assert.equal(indexRes.status, 200);
    const html = await indexRes.text();
    assert.match(html, /QNX-PULSE/);

    const lintRes = await fetch(`${base}/api/analyze/mkifs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ content: BROKEN_BUILDFILE_SAMPLE })
    });
    assert.equal(lintRes.status, 200);
    const lintData = await lintRes.json();
    assert.equal(lintData.status, 'FAIL');
    assert.ok(lintData.totalFindings >= 9);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
