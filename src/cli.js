#!/usr/bin/env node
/**
 * QNX-PULSE CI/CD CLI — QNX SDP 8.0 Buildfile Linter & Real-Time Telemetry Auditor
 * Usage:
 *   node src/cli.js audit --buildfile qnx-target/qnx8_qemu_x86_64.build \
 *     --trace samples/adas_brake_trace.txt --pidin samples/adas_pidin.txt \
 *     --slog2 samples/adas_slog2.txt --wcet-us 500 [--json] [--out report.md]
 */
import fs from 'node:fs';
import path from 'node:path';
import { analyzeMkifs } from './analyzers/mkifsAnalyzer.js';
import { analyzeTelemetry, generateAuditMarkdown } from './analyzers/traceAnalyzer.js';

function printHelp() {
  console.log(`
QNX-PULSE v1.0.0 — QNX SDP 8.0 CI/CD Audit & Hardening CLI

Usage:
  qnx-pulse audit [options]
  qnx-pulse lint --buildfile <path> [--json]

Options:
  --buildfile <path>   Path to QNX 8.0 mkifs .build manifest
  --trace <path>       Path to traceprinter output file
  --pidin <path>       Path to pidin threads output file
  --slog2 <path>       Path to slog2info output file
  --wcet-us <number>   Max allowed synchronous IPC WCET in microseconds (default: 500)
  --json               Emit machine-readable JSON audit payload to stdout
  --out <path>         Write full Markdown RTOS Audit Report to file
  -h, --help           Show this help message

Exit Codes:
  0  PASS (zero Critical mkifs issues, zero deadlocks, zero inversions, zero WCET breaches)
  1  FAIL (CI gate tripped by Critical mkifs error, deadlock, priority inversion, or WCET breach)
  2  USAGE / IO error
`.trim());
}

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') {
      args.help = true;
    } else if (a === '--json') {
      args.json = true;
    } else if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      if (eq > 0) {
        args[a.slice(2, eq)] = a.slice(eq + 1);
      } else {
        const key = a.slice(2);
        const next = argv[i + 1];
        if (next && !next.startsWith('--')) {
          args[key] = next;
          i++;
        } else {
          args[key] = true;
        }
      }
    } else {
      args._.push(a);
    }
  }
  return args;
}

function readOptionalFile(filePath, label) {
  if (!filePath) return null;
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    console.error(`[qnx-pulse] Error: ${label} file not found: ${resolved}`);
    process.exit(2);
  }
  return fs.readFileSync(resolved, 'utf8');
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const cmd = args._[0] || 'audit';

  if (args.help || (!args.buildfile && !args.trace && !args.pidin && !args.slog2)) {
    printHelp();
    process.exit(args.help ? 0 : 2);
  }

  if (cmd !== 'audit' && cmd !== 'lint') {
    console.error(`[qnx-pulse] Unknown command "${cmd}". Expected "audit" or "lint".`);
    process.exit(2);
  }

  const wcetUs = args['wcet-us'] !== undefined ? Number(args['wcet-us']) : 500;
  if (!Number.isFinite(wcetUs) || wcetUs <= 0) {
    console.error(`[qnx-pulse] Invalid --wcet-us value: ${args['wcet-us']}`);
    process.exit(2);
  }

  const buildContent = readOptionalFile(args.buildfile, 'buildfile');
  const traceText = readOptionalFile(args.trace, 'trace');
  const pidinText = readOptionalFile(args.pidin, 'pidin');
  const slog2Text = readOptionalFile(args.slog2, 'slog2');

  const mkifsResult = buildContent !== null
    ? analyzeMkifs(buildContent, { filename: path.basename(args.buildfile) })
    : null;

  const hasTelemetry = traceText !== null || pidinText !== null || slog2Text !== null;
  const telemetryResult = hasTelemetry
    ? analyzeTelemetry({
        traceText: traceText || '',
        pidinText: pidinText || '',
        slog2Text: slog2Text || '',
        wcetUs
      })
    : null;

  const criticalMkifs = mkifsResult ? mkifsResult.counts.CRITICAL : 0;
  const deadlocks = telemetryResult ? telemetryResult.pidin.deadlockCycles.length : 0;
  const inversions = telemetryResult ? telemetryResult.trace.priorityInversions.length : 0;
  const breaches = telemetryResult ? telemetryResult.trace.stats.breachCount : 0;
  const sev01Faults = telemetryResult
    ? telemetryResult.slog2.criticalFaults.filter((f) => f.severity <= 1).length
    : 0;

  const gatePassed =
    criticalMkifs === 0 &&
    deadlocks === 0 &&
    inversions === 0 &&
    breaches === 0 &&
    sev01Faults === 0;

  const summary = {
    tool: 'qnx-pulse',
    version: '1.0.0',
    gate: gatePassed ? 'PASS' : 'FAIL',
    exitCode: gatePassed ? 0 : 1,
    wcetUs,
    failures: {
      criticalMkifs,
      deadlocks,
      priorityInversions: inversions,
      wcetBreaches: breaches,
      slog2Sev01Critical: sev01Faults
    },
    mkifs: mkifsResult,
    telemetry: telemetryResult
      ? {
          status: telemetryResult.status,
          score: telemetryResult.score,
          stats: telemetryResult.trace.stats,
          priorityInversions: telemetryResult.trace.priorityInversions,
          deadlockCycles: telemetryResult.pidin.deadlockCycles,
          inversionSuspects: telemetryResult.pidin.inversionSuspects,
          slog2CriticalCount: telemetryResult.slog2.criticalCount,
          correlations: telemetryResult.correlations
        }
      : null
  };

  if (args.out) {
    const outPath = path.resolve(args.out);
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    const md = generateAuditMarkdown({
      mkifsResult,
      telemetryResult,
      targetName: args.buildfile ? path.basename(args.buildfile) : 'QNX 8.0 Target'
    });
    fs.writeFileSync(outPath, md, 'utf8');
  }

  if (args.json) {
    console.log(JSON.stringify(summary, null, 2));
    process.exit(summary.exitCode);
  }

  // Human-readable CI report
  console.log('====================================================================');
  console.log(`  QNX-PULSE v1.0.0 — QNX SDP 8.0 RTOS & Hardening Audit`);
  console.log('====================================================================');

  if (mkifsResult) {
    console.log(
      `\n[mkifs] ${path.basename(args.buildfile)} -> Score ${mkifsResult.score}/100 (${mkifsResult.status}) | Kernel: ${mkifsResult.parsed.kernel} | Arch: ${mkifsResult.parsed.arch}`
    );
    console.log(
      `        Critical: ${mkifsResult.counts.CRITICAL} | High: ${mkifsResult.counts.HIGH} | Medium: ${mkifsResult.counts.MEDIUM}`
    );
    for (const f of mkifsResult.findings) {
      console.log(`        - [${f.severity}] ${f.ruleId} (line ${f.line}): ${f.title}`);
    }
  }

  if (telemetryResult) {
    const { trace, pidin, slog2 } = telemetryResult;
    if (traceText !== null) {
      console.log(
        `\n[trace] IPC RTTs: ${trace.stats.count} | p50=${trace.stats.p50Us}us p95=${trace.stats.p95Us}us p99=${trace.stats.p99Us}us max=${trace.stats.maxUs}us (WCET budget ${wcetUs}us)`
      );
      console.log(
        `        WCET Breaches: ${trace.stats.breachCount} | Priority Inversions: ${trace.priorityInversions.length}`
      );
      for (const inv of trace.priorityInversions) {
        console.log(
          `        ! INVERSION seq=${inv.seq}: ${inv.clientProc}(prio ${inv.clientPrio}) blocked ${inv.inversionDelayUs}us on ${inv.serverProc}(prio ${inv.serverEffectivePrio}); preempted by ${inv.preemptorProc}(prio ${inv.preemptorPrio})`
        );
        console.log(`          Fix: ${inv.remediation}`);
      }
    }
    if (pidinText !== null) {
      console.log(
        `\n[pidin] Threads: ${pidin.threadCount} | Wait-For Edges: ${pidin.waitEdges.length} | Deadlock Cycles: ${pidin.deadlockCycles.length}`
      );
      for (const c of pidin.deadlockCycles) {
        console.log(`        ! DEADLOCK CYCLE: ${c.summary}`);
      }
      for (const s of pidin.inversionSuspects) {
        console.log(`        ~ INVERSION SUSPECT: ${s.note}`);
      }
    }
    if (slog2Text !== null) {
      console.log(
        `\n[slog2] Entries: ${slog2.entryCount} | Critical Faults (Sev 0-2): ${slog2.criticalCount}`
      );
      for (const corr of telemetryResult.correlations) {
        console.log(`        ! [${corr.severity}] ${corr.summary}`);
      }
    }
  }

  if (args.out) {
    console.log(`\n[report] Markdown audit written to: ${path.resolve(args.out)}`);
  }

  console.log('\n--------------------------------------------------------------------');
  console.log(`  FINAL CI GATE: ${summary.gate} (exit code ${summary.exitCode})`);
  console.log('--------------------------------------------------------------------');
  process.exit(summary.exitCode);
}

main();
