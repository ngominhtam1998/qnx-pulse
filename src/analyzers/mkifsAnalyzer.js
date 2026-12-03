/**
 * QNX-PULSE — Pure Zero-Dependency QNX SDP 8.0 mkifs Buildfile & secpol Analyzer
 * Isomorphic ES Module (runs identically in Node.js CLI/Server and Browser Studio).
 */

export const HARDENED_BUILDFILE_SAMPLE = `# QNX SDP 8.0 QEMU x86_64 Multiboot Image Buildfile (Instrumented Microkernel + Least-Privilege IPC)
# Build:  mkifs -M qnx8_qemu_x86_64.build qnx8_pulse_x86_64.ifs
# Launch: qemu-system-x86_64 -kernel qnx8_pulse_x86_64.ifs -serial stdio -m 512M -smp 4

[virtual=x86_64,multiboot] boot = {
    startup-x86 -D 8250
    PATH=/proc/boot:/bin:/usr/bin LD_LIBRARY_PATH=/proc/boot:/usr/lib procnto-smp-instr
}

[+script] init = {
    slogger2 -U 21:21 &
    waitfor /dev/slog2 4

    secpolpush /etc/system/config/sensor_policy.secpol
    display_msg "=== QNX SDP 8.0 QNX-PULSE RTOS Target Booting on QEMU x86_64 ==="

    tracelogger -n 1 -s 5 -f /tmp/adas_brake.kev &
    /usr/bin/qnx8_rt_sensor_ipc &
    waitfor /proc/boot/sh 2
    sh &
}

[type=dir] /bin
[type=dir] /sbin
[type=dir] /tmp
[type=dir] /usr/bin
[type=dir] /usr/lib
[type=dir] /etc/system/config

[uid=0 gid=0 perms=0755]
/bin/sh=/proc/boot/sh
/bin/pidin=pidin
/bin/slog2info=slog2info
/bin/tracelogger=tracelogger
/bin/traceprinter=traceprinter
/sbin/secpolpush=secpolpush

[uid=1000 gid=1000 perms=0555]
/usr/bin/qnx8_rt_sensor_ipc=build/x86_64/qnx8_rt_sensor_ipc
/etc/system/config/sensor_policy.secpol=sensor_policy.secpol
`;

export const BROKEN_BUILDFILE_SAMPLE = `# UNHARDENED / BROKEN QNX 8.0 Buildfile (Demonstrates 9 Real mkifs & Security Pitfalls)
[virtual = x86_64,multiboot] boot = {
    startup-x86
    PATH=/proc/boot:/bin:/usr/bin LD_LIBRARY_PATH=/proc/boot:/usr/lib procnto-smp
}

[+script] init = {
    /usr/bin/qnx8_rt_sensor_ipc --no-inherit &
    tracelogger -n 1 -s 5 -f /tmp/adas_brake.kev &
    slogger2 &
    display_msg "Booting unhardened ADAS image..."
}

[type=dir] /bin
[type=dir] /tmp
[type=dir] /usr/bin

[uid=0 gid=0 perms=0777]
/usr/bin/qnx8_rt_sensor_ipc=build/x86_64/qnx8_rt_sensor_ipc
/usr/bin/qnx8_rt_sensor_ipc=build/x86_64/qnx8_rt_sensor_ipc_backup
/bin/tracelogger=tracelogger
/bin/slog2info=slog2info
`;

const SYSTEM_PREFIXES = ['/bin/', '/sbin/', '/proc/', '/lib/', '/usr/lib/'];
const SYSTEM_TOOLS = new Set([
  '/bin/sh',
  '/bin/pidin',
  '/bin/slog2info',
  '/bin/tracelogger',
  '/bin/traceprinter',
  '/sbin/secpolpush',
  '/bin/slogger2',
  '/bin/ksh'
]);

function stripInlineComment(line) {
  let inQuotes = false;
  let quoteChar = '';
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inQuotes) {
      if (ch === quoteChar && line[i - 1] !== '\\') inQuotes = false;
    } else if (ch === '"' || ch === "'") {
      inQuotes = true;
      quoteChar = ch;
    } else if (ch === '#') {
      return line.slice(0, i);
    }
  }
  return line;
}

function parseAttributes(bracketInner) {
  const attrs = {};
  // Normalize spaces around '=' only for semantic extraction (separate syntax rule checks raw string!)
  const normalized = bracketInner.replace(/\s*=\s*/g, '=');
  const tokens = normalized.trim().split(/\s+/).filter(Boolean);
  for (const tok of tokens) {
    const eq = tok.indexOf('=');
    if (eq > 0) {
      attrs[tok.slice(0, eq)] = tok.slice(eq + 1);
    } else {
      attrs[tok] = true;
    }
  }
  return attrs;
}

function sanitizeSecpolName(targetPath) {
  const base = targetPath.split('/').pop() || 'service';
  return base.replace(/[^a-zA-Z0-9_]/g, '_').replace(/^[^a-zA-Z]/, 'svc_') + '_t';
}

export function generateSecpolDraft(parsed) {
  const services = parsed.customServices.length > 0
    ? parsed.customServices
    : [{ target: '/usr/bin/qnx8_rt_sensor_ipc', uid: '1000', gid: '1000' }];

  const typeBlocks = services.map((svc) => {
    const typeName = sanitizeSecpolName(svc.target);
    return [
      `type ${typeName} {`,
      `    # Derived from ${svc.target} (recommended uid=${svc.uid === '0' ? '1000' : svc.uid} gid=${svc.gid === '0' ? '1000' : svc.gid})`,
      `    ability nonroot/priority:10-63;`,
      `    ability nonroot/slog2;`,
      `    channel_create;`,
      `}`
    ].join('\n');
  });

  const primaryType = sanitizeSecpolName(services[0].target);

  return [
    `# Auto-generated QNX SDP 8.0 Least-Privilege Security Policy Draft (QNX-PULSE)`,
    `# Compile on QNX SDP 8.0 host: secpol -o sensor_policy.secpol sensor_policy.secpol.cfg`,
    `# Enforce inside [+script]:    secpolpush /etc/system/config/sensor_policy.secpol`,
    ``,
    `allow_attach_channel ${primaryType};`,
    ``,
    ...typeBlocks,
    ``,
    `type rt_client_t {`,
    `    ability nonroot/priority:10-63;`,
    `    ability nonroot/slog2;`,
    `    connect_attach ${primaryType};`,
    `}`
  ].join('\n');
}

export function generateHostCommands(parsed, buildfileName = 'qnx8_qemu_x86_64.build') {
  const isArm = /aarch64|arm/i.test(parsed.arch || '');
  const arch = isArm ? 'aarch64le' : 'x86_64';
  const variant = isArm ? 'gcc_ntoaarch64le' : 'gcc_ntox86_64';
  const ifsOut = `qnx8_pulse_${arch}.ifs`;
  const primarySvc = parsed.customServices[0]?.target?.split('/').pop() || 'qnx8_rt_sensor_ipc';

  return {
    arch,
    envSetup: 'source ~/qnx800/qnxsdp-env.sh',
    qcc: `qcc -V${variant} -O2 -Wall -Wextra qnx-target/qnx8_rt_sensor_ipc.c -lslog2 -o build/${arch}/${primarySvc}`,
    mkifs: `mkifs -M ${buildfileName} ${ifsOut}`,
    mkqnximage: `mkqnximage --type=qemu --arch=${arch} --build`,
    qemu: isArm
      ? `qemu-system-aarch64 -M virt -cpu cortex-a72 -smp 4 -m 1G -nographic -kernel ${ifsOut}`
      : `qemu-system-x86_64 -kernel ${ifsOut} -serial stdio -m 512M -smp 4 -nographic`,
    capture: `tracelogger -n 1 -s 5 -f /tmp/adas_brake.kev && traceprinter -f /tmp/adas_brake.kev > /tmp/trace.txt && pidin threads > /tmp/pidin.txt && slog2info > /tmp/slog2.txt`
  };
}

/**
 * Lint & parse a QNX SDP 8.0 mkifs .build manifest against 10 real safety/syntax rules.
 */
export function analyzeMkifs(content, options = {}) {
  const text = String(content || '');
  const lines = text.split(/\r?\n/);
  const buildfileName = options.filename || 'qnx8_qemu_x86_64.build';

  const findings = [];
  const entries = [];
  const customServices = [];
  const scriptCommands = [];
  const seenTargets = new Map();

  let arch = 'x86_64';
  let virtualSpec = '';
  let kernel = null;
  let startupLine = null;
  let hasSerialDebug = false;
  let usesTracelogger = false;
  let hasSlogger2 = false;
  let slogger2Line = null;
  let slogger2HasUserDrop = false;
  let hasWaitforSlog2 = false;
  let hasSecpolpush = false;
  let hasSh = false;
  let hasPidin = false;

  let activeBlock = null; // 'boot' | 'script' | 'other'
  let braceDepth = 0;
  let blockStartLine = null;
  let currentAttrs = { uid: '0', gid: '0', perms: '0755' };

  const pushFinding = (ruleId, severity, line, title, detail, fix) => {
    findings.push({ ruleId, severity, line, title, detail, fix });
  };

  for (let idx = 0; idx < lines.length; idx++) {
    const lineNo = idx + 1;
    const raw = lines[idx];
    const code = stripInlineComment(raw).trim();
    if (!code) continue;

    // Track attributes in [...] brackets
    const bracketMatches = [...code.matchAll(/\[([^\]]*)\]/g)];
    for (const m of bracketMatches) {
      const inner = m[1];
      // RULE MKIFS-001: Whitespace around '=' inside [...] brackets
      if (/\s+=\s*|\s*=\s+/.test(inner)) {
        pushFinding(
          'MKIFS-001',
          'CRITICAL',
          lineNo,
          'Whitespace around "=" inside attribute brackets',
          `QNX mkifs rejects spaces around "=" inside [${inner}]. Attribute lists require tight key=value tokens.`,
          `Remove spaces around "=": [${inner.replace(/\s*=\s*/g, '=')}]`
        );
      }

      const parsedAttrs = parseAttributes(inner);
      if (parsedAttrs.virtual) {
        virtualSpec = String(parsedAttrs.virtual);
        if (/aarch64|arm/i.test(virtualSpec)) arch = 'aarch64le';
        else if (/x86_64|x86/i.test(virtualSpec)) arch = 'x86_64';
      }

      // If this line only sets file-section attributes (not a block header or [type=dir])
      if (!code.includes('{') && !parsedAttrs.type && !parsedAttrs['+script'] && !parsedAttrs.virtual) {
        currentAttrs = {
          uid: parsedAttrs.uid ?? currentAttrs.uid,
          gid: parsedAttrs.gid ?? currentAttrs.gid,
          perms: parsedAttrs.perms ?? currentAttrs.perms,
          dperms: parsedAttrs.dperms ?? currentAttrs.dperms
        };
      }

      // RULE MKIFS-006: World-writable 0777 / 0666 permissions
      for (const permKey of ['perms', 'dperms']) {
        const val = parsedAttrs[permKey];
        if (val && /^(0?777|0?666)$/.test(val)) {
          pushFinding(
            'MKIFS-006',
            'HIGH',
            lineNo,
            `World-writable permissions (${permKey}=${val})`,
            `Granting ${val} permissions inside the IFS image violates QNX 8.0 least-privilege hardening and allows non-root tampering.`,
            `Use restrictive read/execute modes such as perms=0555 for binaries or perms=0755 for system tools.`
          );
        }
      }
    }

    // Track block open/close
    const opens = (code.match(/\{/g) || []).length;
    const closes = (code.match(/\}/g) || []).length;

    if (opens > 0 && braceDepth === 0) {
      blockStartLine = lineNo;
      if (/\[[^\]]*virtual/.test(code) || /\bboot\s*=/.test(code)) {
        activeBlock = 'boot';
      } else if (/\[[^\]]*\+script/.test(code) || /\binit\s*=/.test(code)) {
        activeBlock = 'script';
      } else {
        activeBlock = 'other';
      }
    }

    if (activeBlock === 'boot') {
      if (/\bstartup-[a-zA-Z0-9_-]+/.test(code)) {
        startupLine = { line: lineNo, text: code };
        if (/-D\s*8250/.test(code)) hasSerialDebug = true;
      }
      if (/\bprocnto-smp-instr\b/.test(code)) {
        kernel = { name: 'procnto-smp-instr', line: lineNo };
      } else if (/\bprocnto(?:-smp)?\b/.test(code)) {
        const m = code.match(/\b(procnto(?:-[a-zA-Z0-9]+)?)\b/);
        kernel = { name: m ? m[1] : 'procnto-smp', line: lineNo };
      }
    } else if (activeBlock === 'script' && !code.startsWith('[')) {
      const cmdClean = code.replace(/[{}]/g, '').trim();
      if (cmdClean) {
        scriptCommands.push({ line: lineNo, cmd: cmdClean });
        if (/\btracelogger\b/.test(cmdClean)) usesTracelogger = true;
        if (/\bslogger2\b/.test(cmdClean)) {
          hasSlogger2 = true;
          if (slogger2Line === null) slogger2Line = lineNo;
          if (/-U\s+\S+/.test(cmdClean)) slogger2HasUserDrop = true;
        }
        if (/waitfor\s+\/dev\/slog2/.test(cmdClean)) hasWaitforSlog2 = true;
        if (/\bsecpolpush\b/.test(cmdClean)) hasSecpolpush = true;
        if (/(^|\s)(\/bin\/|\/proc\/boot\/)?sh(\s|&|$)/.test(cmdClean)) hasSh = true;
      }
    } else if (braceDepth === 0 && !code.startsWith('[') && !code.includes('{') && !code.includes('}')) {
      // File mapping line: e.g. /usr/bin/app=build/x86_64/app or plain binary name
      const eq = code.indexOf('=');
      const target = (eq > 0 ? code.slice(0, eq) : code).trim();
      const host = (eq > 0 ? code.slice(eq + 1) : code).trim();

      if (target) {
        const entry = {
          line: lineNo,
          target,
          host,
          uid: currentAttrs.uid,
          gid: currentAttrs.gid,
          perms: currentAttrs.perms
        };
        entries.push(entry);

        if (/\btracelogger\b/.test(target) || /\btracelogger\b/.test(host)) usesTracelogger = true;
        if (/\/sh$|^sh$/.test(target)) hasSh = true;
        if (/\/pidin$|^pidin$/.test(target)) hasPidin = true;

        // RULE MKIFS-008: Duplicate target paths
        if (seenTargets.has(target)) {
          pushFinding(
            'MKIFS-008',
            'MEDIUM',
            lineNo,
            `Duplicate IFS target path "${target}"`,
            `"${target}" was already declared on line ${seenTargets.get(target)}. Duplicate mappings cause ambiguous image overlays or mkifs conflicts.`,
            `Remove the duplicate "${target}" entry so every target path is unique.`
          );
        } else {
          seenTargets.set(target, lineNo);
        }

        // Identify custom user services
        const isDir = false;
        const isSys = SYSTEM_TOOLS.has(target) || SYSTEM_PREFIXES.some((p) => target.startsWith(p));
        const isConfig = target.endsWith('.secpol') || target.startsWith('/etc/');
        if (!isDir && !isSys && !isConfig && target.startsWith('/')) {
          customServices.push(entry);
        }
      }
    } else if (braceDepth === 0 && /\[type=dir\]/.test(code)) {
      const dirPath = code.replace(/\[[^\]]*\]/g, '').trim();
      if (dirPath) {
        if (seenTargets.has(dirPath)) {
          pushFinding(
            'MKIFS-008',
            'MEDIUM',
            lineNo,
            `Duplicate IFS directory "${dirPath}"`,
            `Directory "${dirPath}" was already declared on line ${seenTargets.get(dirPath)}.`,
            `Deduplicate [type=dir] ${dirPath}.`
          );
        } else {
          seenTargets.set(dirPath, lineNo);
        }
      }
    }

    braceDepth += opens - closes;
    if (braceDepth < 0) {
      pushFinding(
        'MKIFS-002',
        'CRITICAL',
        lineNo,
        'Unexpected closing brace "}"',
        'Found a closing "}" without a matching opening "{" block.',
        'Remove the stray "}" or restore the missing block header.'
      );
      braceDepth = 0;
    }
    if (braceDepth === 0 && closes > 0) {
      activeBlock = null;
      blockStartLine = null;
    }
  }

  // RULE MKIFS-002: Unclosed brace at EOF
  if (braceDepth > 0) {
    pushFinding(
      'MKIFS-002',
      'CRITICAL',
      blockStartLine || lines.length,
      'Unclosed "{ ... }" block in buildfile',
      `Block opened on line ${blockStartLine || 1} is missing ${braceDepth} closing brace(s) "}". mkifs will fail to compile.`,
      'Add the missing closing "}" at the end of the boot or [+script] block.'
    );
  }

  // RULE MKIFS-003: tracelogger requires procnto-smp-instr
  if (usesTracelogger && (!kernel || kernel.name !== 'procnto-smp-instr')) {
    pushFinding(
      'MKIFS-003',
      'CRITICAL',
      kernel?.line || 1,
      'tracelogger requires instrumented microkernel (procnto-smp-instr)',
      `Found tracelogger in the buildfile, but boot kernel is "${kernel ? kernel.name : 'missing'}". QNX 8.0 System Analysis Toolkit (SAT) tracing will fail at runtime without procnto-smp-instr.`,
      'Replace procnto-smp with procnto-smp-instr in the [virtual=...] boot block.'
    );
  }

  // RULE MKIFS-004: Missing slogger2 OR services launched before slogger2
  if (!hasSlogger2) {
    pushFinding(
      'MKIFS-004',
      'HIGH',
      1,
      'Missing slogger2 logging daemon in [+script]',
      'Services calling slog2_register() / slog2f() will silently drop telemetry or fail if slogger2 is not started at boot.',
      'Add "slogger2 -U 21:21 &" followed by "waitfor /dev/slog2 4" at the top of [+script] init.'
    );
  } else {
    const earlyService = scriptCommands.find(
      (c) =>
        c.line < slogger2Line &&
        !/^(display_msg|#|slogger2|waitfor)/.test(c.cmd)
    );
    if (earlyService) {
      pushFinding(
        'MKIFS-004',
        'HIGH',
        earlyService.line,
        'Service started before slogger2 daemon',
        `"${earlyService.cmd}" starts on line ${earlyService.line}, before slogger2 on line ${slogger2Line}. Early slog2_register() calls will race and fail.`,
        'Move "slogger2 -U 21:21 &" and "waitfor /dev/slog2 4" to the very top of [+script] init.'
      );
    } else if (!hasWaitforSlog2) {
      pushFinding(
        'MKIFS-004',
        'MEDIUM',
        slogger2Line,
        'Missing "waitfor /dev/slog2" barrier after slogger2',
        'Starting slogger2 in the background without waitfor /dev/slog2 can cause a boot race with real-time services.',
        'Add "waitfor /dev/slog2 4" immediately after "slogger2 -U 21:21 &".'
      );
    }
  }

  // RULE MKIFS-005: Unhardened custom services running as uid=0 without secpolpush
  const seenRootSvc = new Set();
  const rootCustomServices = customServices.filter((s) => {
    if (s.uid !== '0' || seenRootSvc.has(s.target)) return false;
    seenRootSvc.add(s.target);
    return true;
  });
  if (rootCustomServices.length > 0 && !hasSecpolpush) {
    for (const svc of rootCustomServices) {
      pushFinding(
        'MKIFS-005',
        'HIGH',
        svc.line,
        `Custom service "${svc.target}" packaged as uid=0 without secpolpush`,
        `Running custom application "${svc.target}" with uid=0 and no QNX secpol policy violates QNX 8.0 safety-critical least-privilege isolation.`,
        `Package under [uid=1000 gid=1000 perms=0555], call procmgr_ability() + setuid(), and enforce "secpolpush /etc/system/config/sensor_policy.secpol" in [+script].`
      );
    }
  } else if (!hasSecpolpush && customServices.length > 0) {
    pushFinding(
      'MKIFS-005',
      'MEDIUM',
      1,
      'Missing secpolpush security policy enforcement',
      'Custom services are included in the IFS without loading a compiled QNX 8.0 secpol policy via secpolpush.',
      'Include /sbin/secpolpush and invoke "secpolpush /etc/system/config/sensor_policy.secpol" before starting application services.'
    );
  }

  // RULE MKIFS-007: Missing startup-x86 -D 8250 on x86_64 QEMU multiboot
  if (arch === 'x86_64' && startupLine && !hasSerialDebug) {
    pushFinding(
      'MKIFS-007',
      'MEDIUM',
      startupLine.line,
      'Missing "-D 8250" serial debug flag on startup-x86',
      'QEMU x86_64 launched with "-serial stdio" produces no early kernel console output unless startup-x86 includes "-D 8250".',
      'Change startup line to: startup-x86 -D 8250'
    );
  }

  // RULE MKIFS-009: Missing /bin/sh or pidin diagnostic binaries
  if (!hasSh || !hasPidin) {
    const missing = [!hasSh ? '/bin/sh' : null, !hasPidin ? '/bin/pidin' : null].filter(Boolean);
    pushFinding(
      'MKIFS-009',
      'MEDIUM',
      lines.length,
      `Missing diagnostic utility (${missing.join(', ')})`,
      `Target IFS is missing ${missing.join(' and ')}. Without shell + pidin, developers cannot capture thread state or diagnose IPC deadlocks on target.`,
      'Add "/bin/sh=/proc/boot/sh" and "/bin/pidin=pidin" under [uid=0 gid=0 perms=0755].'
    );
  }

  // RULE MKIFS-010: slogger2 running as root without -U user drop
  if (hasSlogger2 && !slogger2HasUserDrop) {
    pushFinding(
      'MKIFS-010',
      'MEDIUM',
      slogger2Line,
      'slogger2 launched without non-root "-U" privilege drop',
      'Running slogger2 as uid=0 leaves the system logger unnecessarily privileged in QNX 8.0.',
      'Launch slogger2 with non-root UID:GID drop: "slogger2 -U 21:21 &".'
    );
  }

  const counts = {
    CRITICAL: findings.filter((f) => f.severity === 'CRITICAL').length,
    HIGH: findings.filter((f) => f.severity === 'HIGH').length,
    MEDIUM: findings.filter((f) => f.severity === 'MEDIUM').length,
    LOW: findings.filter((f) => f.severity === 'LOW').length
  };

  const penalty =
    counts.CRITICAL * 25 +
    counts.HIGH * 15 +
    counts.MEDIUM * 8 +
    counts.LOW * 3;
  const score = Math.max(0, 100 - penalty);
  const status = counts.CRITICAL > 0 ? 'FAIL' : counts.HIGH > 0 ? 'WARN' : 'PASS';

  const parsed = {
    arch,
    virtualSpec,
    kernel: kernel?.name || 'unknown',
    startupLine: startupLine?.text || null,
    hasSerialDebug,
    usesTracelogger,
    hasSlogger2,
    slogger2HasUserDrop,
    hasSecpolpush,
    hasSh,
    hasPidin,
    entries,
    customServices,
    scriptCommands
  };

  return {
    status,
    score,
    counts,
    totalFindings: findings.length,
    findings,
    parsed,
    secpolDraft: generateSecpolDraft(parsed),
    commands: generateHostCommands(parsed, buildfileName)
  };
}
