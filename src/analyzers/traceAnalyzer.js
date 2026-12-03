/**
 * QNX-PULSE — Pure Zero-Dependency QNX SDP 8.0 Telemetry Analyzer
 * Parses:
 *   - traceprinter (QNX SAT kernel trace -> CPU scheduling Gantt, IPC RTT/WCET, Priority Inversion)
 *   - pidin threads (Thread priority/state table, IPC SEND/REPLY Wait-For Deadlock Cycle Finder)
 *   - slog2info (Sev 0..7 parser & Critical Fault Correlator)
 * Generates complete Markdown RTOS Audit Reports.
 * Isomorphic ES Module (Node.js + Browser).
 */

export const SLOG2_SEVERITY_NAMES = {
  0: 'SHUTDOWN',
  1: 'CRITICAL',
  2: 'ERROR',
  3: 'WARNING',
  4: 'NOTICE',
  5: 'INFO',
  6: 'DEBUG1',
  7: 'DEBUG2'
};

function parseTimestampToUs(token) {
  if (!token) return null;
  const cleaned = token.replace(/^(?:USR|SYS|T|TIME):/i, '').trim();
  let m;
  if ((m = cleaned.match(/^(\d+(?:\.\d+)?)us$/i))) return parseFloat(m[1]);
  if ((m = cleaned.match(/^(\d+(?:\.\d+)?)ms$/i))) return parseFloat(m[1]) * 1000;
  if ((m = cleaned.match(/^(\d+(?:\.\d+)?)ns$/i))) return parseFloat(m[1]) / 1000;
  if ((m = cleaned.match(/^(\d+(?:\.\d+)?)s$/i))) return Math.round(parseFloat(m[1]) * 1e6 * 1000) / 1000;
  if ((m = cleaned.match(/^(\d+(?:\.\d+)?)$/))) return parseFloat(m[1]);
  return null;
}

function parseKeyValues(str) {
  const kv = {};
  const re = /([a-zA-Z_][a-zA-Z0-9_]*)[:=]([^\s,]+)/g;
  let m;
  while ((m = re.exec(str)) !== null) {
    kv[m[1].toLowerCase()] = m[2];
  }
  return kv;
}

function percentile(sorted, p) {
  if (!sorted.length) return 0;
  if (sorted.length === 1) return sorted[0];
  const idx = Math.ceil((p / 100) * sorted.length) - 1;
  return sorted[Math.max(0, Math.min(sorted.length - 1, idx))];
}

function round1(n) {
  return Math.round(n * 10) / 10;
}

function normalizeIpcSubclass(sub) {
  const s = (sub || '').toUpperCase();
  if (/^(MSG_SEND|SEND|SEND_MESSAGE)/.test(s)) return 'SEND';
  if (/^(MSG_RECEIVE|RECEIVE|REC_MESSAGE)/.test(s)) return 'RECEIVE';
  if (/^(MSG_REPLY|REPLY|REPLY_MESSAGE)/.test(s)) return 'REPLY';
  return null;
}

function normalizeThreadState(sub) {
  const s = (sub || '').toUpperCase();
  if (s === 'THRUNNING' || s === 'RUNNING') return 'RUNNING';
  if (s === 'THREADY' || s === 'READY') return 'READY';
  if (s === 'THREPLY' || s === 'REPLY') return 'REPLY';
  if (s === 'THRECEIVE' || s === 'RECEIVE') return 'RECEIVE';
  if (s === 'THSEND' || s === 'SEND') return 'SEND';
  if (s === 'THNANOSLEEP' || s === 'NANOSLEEP') return 'SLEEP';
  if (s === 'THCONDVAR' || s === 'CONDVAR') return 'CONDVAR';
  return null;
}

/**
 * Parse QNX SDP 8.0 `traceprinter` text output and analyze IPC WCET + Priority Inversion.
 */
export function parseTraceprinter(text, options = {}) {
  const wcetUs = Number.isFinite(Number(options.wcetUs)) ? Number(options.wcetUs) : 500;
  const highPrioThreshold = Number.isFinite(Number(options.highPrioThreshold))
    ? Number(options.highPrioThreshold)
    : 50;

  const lines = String(text || '').split(/\r?\n/);
  const events = [];
  const procNames = new Map();
  let cpuCount = 1;

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i].trim();
    if (!raw || raw.startsWith('#') || raw.startsWith('---') || /^(EVENT|TRACE|HEADER|TIME-STAMP)/i.test(raw)) {
      continue;
    }

    // Match formats:
    // 1) t:0x0001 CPU:00 USR:00000000.000120s COMM MSG_SENDV pid:41002 ...
    // 2) 000001 00 120us COMM MSG_SENDV pid:41002 ...
    // 3) CPU:00 120us THREAD THRUNNING pid:41001 ...
    const tokens = raw.split(/\s+/);
    if (tokens.length < 4) continue;

    let cpu = 0;
    let timeUs = null;
    let classIdx = -1;

    for (let t = 0; t < Math.min(tokens.length, 5); t++) {
      const tok = tokens[t];
      const cpuMatch = tok.match(/^CPU[:=]?(\d+)$/i);
      if (cpuMatch) {
        cpu = parseInt(cpuMatch[1], 10);
        continue;
      }
      if (/^(?:USR:|SYS:)?\d+(?:\.\d+)?(?:us|ms|ns|s)$/i.test(tok)) {
        timeUs = parseTimestampToUs(tok);
        continue;
      }
      if (/^(COMM|THREAD|PROCESS|INT|SYSTEM|CONTROL|KER_CALL|USER)$/i.test(tok)) {
        classIdx = t;
        break;
      }
    }

    // Fallback positional check: [EventIdx] [CPU] [Time] [Class] [SubClass] [Details...]
    if (classIdx === -1) {
      for (let t = 0; t < Math.min(tokens.length, 6); t++) {
        if (/^(COMM|THREAD|PROCESS|INT|SYSTEM|CONTROL|KER_CALL|USER)$/i.test(tokens[t])) {
          classIdx = t;
          break;
        }
      }
    }

    if (classIdx === -1 || classIdx + 1 >= tokens.length) continue;

    // Extract CPU/Time from tokens before classIdx if still missing
    if (timeUs === null && classIdx >= 1) {
      timeUs = parseTimestampToUs(tokens[classIdx - 1]);
    }
    if (classIdx >= 2 && /^\d+$/.test(tokens[classIdx - 2])) {
      cpu = parseInt(tokens[classIdx - 2], 10);
    }
    if (timeUs === null) continue;

    const eventClass = tokens[classIdx].toUpperCase();
    const subClass = tokens[classIdx + 1].toUpperCase();
    const detailStr = tokens.slice(classIdx + 2).join(' ');
    const kv = parseKeyValues(detailStr);

    const pid = kv.pid ? parseInt(kv.pid, 10) : null;
    const tid = kv.tid ? parseInt(kv.tid, 10) : 1;
    const prio = kv.prio !== undefined ? parseInt(kv.prio, 10) : (kv.priority !== undefined ? parseInt(kv.priority, 10) : null);
    const rcvPid = kv.rcv_pid ? parseInt(kv.rcv_pid, 10) : (kv.srv_pid ? parseInt(kv.srv_pid, 10) : (kv.dst_pid ? parseInt(kv.dst_pid, 10) : null));
    const clientPid = kv.client_pid ? parseInt(kv.client_pid, 10) : (kv.src_pid ? parseInt(kv.src_pid, 10) : null);
    const seq = kv.seq ? parseInt(kv.seq, 10) : null;
    const proc = kv.proc || kv.name || (pid !== null ? procNames.get(pid) : null) || (pid !== null ? `pid_${pid}` : 'kernel');

    if (pid !== null && (kv.proc || kv.name)) {
      procNames.set(pid, kv.proc || kv.name);
    }
    if (cpu + 1 > cpuCount) cpuCount = cpu + 1;

    events.push({
      idx: events.length,
      line: i + 1,
      cpu,
      timeUs,
      eventClass,
      subClass,
      pid,
      tid,
      prio,
      proc,
      rcvPid,
      clientPid,
      seq,
      kv,
      details: detailStr
    });
  }

  // Sort chronologically while preserving file order for ties
  events.sort((a, b) => (a.timeUs - b.timeUs) || (a.idx - b.idx));

  // Backfill known process names
  for (const ev of events) {
    if (ev.pid !== null && procNames.has(ev.pid)) {
      ev.proc = procNames.get(ev.pid);
    }
  }

  const minTimeUs = events.length ? events[0].timeUs : 0;
  const maxTimeUs = events.length ? events[events.length - 1].timeUs : 0;

  // Build Multi-Core CPU Scheduling Slices
  const activeOnCpu = new Map(); // cpu -> slice
  const cpuSlices = [];

  for (const ev of events) {
    const state = ev.eventClass === 'THREAD' ? normalizeThreadState(ev.subClass) : null;
    if (state === 'RUNNING') {
      const prev = activeOnCpu.get(ev.cpu);
      if (prev && ev.timeUs > prev.startUs) {
        prev.endUs = ev.timeUs;
        cpuSlices.push(prev);
      }
      activeOnCpu.set(ev.cpu, {
        cpu: ev.cpu,
        startUs: ev.timeUs,
        endUs: ev.timeUs,
        pid: ev.pid,
        tid: ev.tid,
        proc: ev.proc,
        prio: ev.prio ?? 0,
        state: 'RUNNING'
      });
    } else if (state && state !== 'RUNNING') {
      const prev = activeOnCpu.get(ev.cpu);
      if (prev && prev.pid === ev.pid && prev.tid === ev.tid) {
        if (ev.timeUs > prev.startUs) {
          prev.endUs = ev.timeUs;
          cpuSlices.push(prev);
        }
        activeOnCpu.delete(ev.cpu);
      }
    }
  }
  const traceEndPad = maxTimeUs + Math.max(20, Math.round((maxTimeUs - minTimeUs) * 0.02));
  for (const slice of activeOnCpu.values()) {
    slice.endUs = Math.max(slice.startUs + 15, traceEndPad);
    cpuSlices.push(slice);
  }
  cpuSlices.sort((a, b) => (a.cpu - b.cpu) || (a.startUs - b.startUs));

  // Match Synchronous QNX IPC Round-Trips: SEND -> RECEIVE -> REPLY
  const pendingSends = []; // unmatched SEND transactions
  const activeReceives = []; // matched SEND+RECEIVE awaiting REPLY
  const ipcTransactions = [];

  for (const ev of events) {
    if (ev.eventClass !== 'COMM') continue;
    const ipcType = normalizeIpcSubclass(ev.subClass);
    if (!ipcType) continue;

    if (ipcType === 'SEND') {
      pendingSends.push({
        seq: ev.seq ?? (ipcTransactions.length + pendingSends.length + activeReceives.length + 1),
        clientPid: ev.pid,
        clientTid: ev.tid,
        clientProc: ev.proc,
        clientPrio: ev.prio ?? 0,
        serverPid: ev.rcvPid,
        serverProc: ev.rcvPid !== null ? (procNames.get(ev.rcvPid) || `pid_${ev.rcvPid}`) : null,
        serverPrio: null,
        sendCpu: ev.cpu,
        tSendUs: ev.timeUs,
        tRecvUs: null,
        tReplyUs: null
      });
    } else if (ipcType === 'RECEIVE') {
      // Match pending SEND by seq or serverPid/clientPid
      const matchIdx = pendingSends.findIndex((tx) => {
        if (ev.seq !== null && tx.seq === ev.seq) return true;
        if (ev.clientPid !== null && tx.clientPid === ev.clientPid && (tx.serverPid === null || tx.serverPid === ev.pid)) return true;
        if (tx.serverPid !== null && tx.serverPid === ev.pid && ev.seq === null) return true;
        return false;
      });
      if (matchIdx !== -1) {
        const tx = pendingSends.splice(matchIdx, 1)[0];
        tx.serverPid = ev.pid;
        tx.serverProc = ev.proc;
        tx.serverPrio = ev.prio;
        tx.recvCpu = ev.cpu;
        tx.tRecvUs = ev.timeUs;
        activeReceives.push(tx);
      }
    } else if (ipcType === 'REPLY') {
      // Prefer activeReceives, fallback to pendingSends if RECEIVE wasn't logged
      let matchIdx = activeReceives.findIndex((tx) => {
        if (ev.seq !== null && tx.seq === ev.seq) return true;
        if (ev.clientPid !== null && tx.clientPid === ev.clientPid && tx.serverPid === ev.pid) return true;
        if (tx.serverPid === ev.pid && ev.seq === null) return true;
        return false;
      });
      let tx = null;
      if (matchIdx !== -1) {
        tx = activeReceives.splice(matchIdx, 1)[0];
      } else {
        matchIdx = pendingSends.findIndex((s) => {
          if (ev.seq !== null && s.seq === ev.seq) return true;
          if (ev.clientPid !== null && s.clientPid === ev.clientPid) return true;
          if (s.serverPid === ev.pid) return true;
          return false;
        });
        if (matchIdx !== -1) {
          tx = pendingSends.splice(matchIdx, 1)[0];
          tx.serverPid = ev.pid;
          tx.serverProc = ev.proc;
          tx.serverPrio = ev.prio;
          tx.tRecvUs = tx.tSendUs;
        }
      }

      if (tx) {
        tx.tReplyUs = ev.timeUs;
        tx.replyCpu = ev.cpu;
        if (tx.serverPrio === null && ev.prio !== null) tx.serverPrio = ev.prio;
        tx.serverReplyPrio = ev.prio ?? tx.serverPrio;
        tx.dispatchUs = round1(Math.max(0, (tx.tRecvUs ?? tx.tSendUs) - tx.tSendUs));
        tx.serviceUs = round1(Math.max(0, tx.tReplyUs - (tx.tRecvUs ?? tx.tSendUs)));
        tx.rttUs = round1(Math.max(0, tx.tReplyUs - tx.tSendUs));
        tx.breach = tx.rttUs > wcetUs;
        ipcTransactions.push(tx);
      }
    }
  }

  ipcTransactions.sort((a, b) => a.tSendUs - b.tSendUs);

  // Detect Priority Inversions across IPC transactions + CPU slices
  const priorityInversions = [];
  for (const tx of ipcTransactions) {
    const effServerPrio = Math.max(
      tx.serverPrio ?? 0,
      tx.serverReplyPrio ?? 0
    );
    const isHighPrioClient = tx.clientPrio >= highPrioThreshold;
    const unboostedServer = effServerPrio > 0 && effServerPrio < tx.clientPrio;

    if (!isHighPrioClient || !unboostedServer) continue;

    // Look for medium-priority preemptor slices stealing the server's CPU core during [tSendUs, tReplyUs]
    const targetCpu = tx.recvCpu ?? tx.sendCpu;
    const overlapping = cpuSlices.filter(
      (s) =>
        s.cpu === targetCpu &&
        s.endUs > tx.tSendUs &&
        s.startUs < tx.tReplyUs &&
        s.pid !== tx.clientPid &&
        s.pid !== tx.serverPid &&
        s.prio > effServerPrio &&
        s.prio < tx.clientPrio
    );

    let preemptor = null;
    let preemptionUs = 0;
    if (overlapping.length > 0) {
      const byPid = new Map();
      for (const s of overlapping) {
        const dur = Math.min(s.endUs, tx.tReplyUs) - Math.max(s.startUs, tx.tSendUs);
        if (dur <= 0) continue;
        const cur = byPid.get(s.pid) || { pid: s.pid, proc: s.proc, prio: s.prio, dur: 0 };
        cur.dur += dur;
        byPid.set(s.pid, cur);
      }
      const ranked = [...byPid.values()].sort((a, b) => b.dur - a.dur);
      if (ranked.length > 0) {
        preemptor = ranked[0];
        preemptionUs = round1(ranked.reduce((acc, r) => acc + r.dur, 0));
      }
    }

    if (preemptor || tx.breach) {
      tx.priorityInversion = true;
      priorityInversions.push({
        seq: tx.seq,
        clientPid: tx.clientPid,
        clientProc: tx.clientProc,
        clientPrio: tx.clientPrio,
        serverPid: tx.serverPid,
        serverProc: tx.serverProc,
        serverEffectivePrio: effServerPrio,
        preemptorPid: preemptor ? preemptor.pid : null,
        preemptorProc: preemptor ? preemptor.proc : 'medium-priority workload',
        preemptorPrio: preemptor ? preemptor.prio : null,
        preemptionUs,
        blockedStartUs: tx.tSendUs,
        blockedEndUs: tx.tReplyUs,
        inversionDelayUs: tx.rttUs,
        rootCause:
          'Server channel created with _NTO_CHF_FIXED_PRIORITY (--no-inherit), preventing QNX 8.0 microkernel priority inheritance from elevating the server thread to the high-priority client.',
        remediation:
          'Use ChannelCreate(0) (remove _NTO_CHF_FIXED_PRIORITY / --no-inherit) so QNX 8.0 automatically boosts server thread priority to match the calling client during MsgReceive -> MsgReply.'
      });
    }
  }

  // Compute IPC Latency Statistics
  const rtts = ipcTransactions.map((t) => t.rttUs).sort((a, b) => a - b);
  const sumRtt = rtts.reduce((a, b) => a + b, 0);
  const breaches = ipcTransactions.filter((t) => t.breach);

  const stats = {
    count: ipcTransactions.length,
    minUs: rtts.length ? rtts[0] : 0,
    meanUs: rtts.length ? round1(sumRtt / rtts.length) : 0,
    p50Us: percentile(rtts, 50),
    p95Us: percentile(rtts, 95),
    p99Us: percentile(rtts, 99),
    maxUs: rtts.length ? rtts[rtts.length - 1] : 0,
    wcetUs,
    breachCount: breaches.length
  };

  return {
    eventCount: events.length,
    cpuCount,
    minTimeUs,
    maxTimeUs,
    durationUs: round1(Math.max(0, maxTimeUs - minTimeUs)),
    events,
    cpuSlices,
    ipcTransactions,
    breaches,
    priorityInversions,
    stats
  };
}

/**
 * Parse QNX SDP 8.0 `pidin threads` output and run IPC SEND/REPLY Wait-For Deadlock Cycle detection.
 */
export function parsePidin(text, options = {}) {
  const highPrioThreshold = Number.isFinite(Number(options.highPrioThreshold))
    ? Number(options.highPrioThreshold)
    : 50;

  const lines = String(text || '').split(/\r?\n/);
  const threads = [];
  const byPid = new Map();
  const byName = new Map();

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i].trim();
    if (!raw || raw.startsWith('#') || raw.startsWith('---') || /^PID\s+TID/i.test(raw)) continue;

    // Columns: PID TID NAME PRIO STATE BLOCKED [CPU%]
    const m = raw.match(
      /^(\d+)\s+(\d+)\s+(\S+)\s+(\d+)([a-zA-Z]?)\s+([A-Z_]+)(?:\s+(\S+))?(?:\s+(\S+))?/
    );
    if (!m) continue;

    const pid = parseInt(m[1], 10);
    const tid = parseInt(m[2], 10);
    const name = m[3];
    const prio = parseInt(m[4], 10);
    const schedPolicy = m[5] || 'r';
    const state = m[6].toUpperCase();
    const blockedRaw = m[7] && m[7] !== '-' && m[7] !== 'none' ? m[7] : null;
    const cpuPct = m[8] ? parseFloat(m[8].replace('%', '')) : 0;

    const thread = {
      line: i + 1,
      pid,
      tid,
      name,
      prio,
      schedPolicy,
      state,
      blockedRaw,
      blockedPid: null,
      cpuPct: Number.isFinite(cpuPct) ? cpuPct : 0
    };
    threads.push(thread);
    if (!byPid.has(pid)) byPid.set(pid, thread);
    byName.set(name, thread);
  }

  // Resolve Wait-For Edges
  const waitEdges = [];
  const adjacency = new Map(); // pid -> Array<{ toPid, state, fromThread, toThread }>

  for (const th of threads) {
    if (!th.blockedRaw) continue;
    if (!['SEND', 'REPLY', 'MUTEX', 'SEM'].includes(th.state)) continue;

    let targetPid = null;
    const numMatch = th.blockedRaw.match(/^(?:pid:)?(\d+)/i);
    if (numMatch) {
      targetPid = parseInt(numMatch[1], 10);
    } else if (byName.has(th.blockedRaw)) {
      targetPid = byName.get(th.blockedRaw).pid;
    }

    if (targetPid !== null && targetPid !== th.pid) {
      th.blockedPid = targetPid;
      const targetThread = byPid.get(targetPid) || { pid: targetPid, name: `pid_${targetPid}`, prio: 0, state: 'UNKNOWN' };
      const edge = {
        fromPid: th.pid,
        fromName: th.name,
        fromPrio: th.prio,
        toPid: targetPid,
        toName: targetThread.name,
        toPrio: targetThread.prio,
        state: th.state
      };
      waitEdges.push(edge);
      if (!adjacency.has(th.pid)) adjacency.set(th.pid, []);
      adjacency.get(th.pid).push(edge);
    }
  }

  // DFS Cycle Detection for SEND/REPLY Deadlocks
  const cycles = [];
  const seenSignatures = new Set();

  for (const startPid of adjacency.keys()) {
    const stack = [];
    const onStack = new Set();

    const dfs = (u) => {
      onStack.add(u);
      const edges = adjacency.get(u) || [];
      for (const e of edges) {
        stack.push(e);
        if (onStack.has(e.toPid)) {
          // Extract cycle from first occurrence of e.toPid
          const startIdx = stack.findIndex((se) => se.fromPid === e.toPid);
          if (startIdx !== -1) {
            const cycleEdges = stack.slice(startIdx);
            const cyclePids = cycleEdges.map((ce) => ce.fromPid);
            const minPid = Math.min(...cyclePids);
            const minIdx = cyclePids.indexOf(minPid);
            const rotatedPids = [...cyclePids.slice(minIdx), ...cyclePids.slice(0, minIdx)];
            const rotatedEdges = [...cycleEdges.slice(minIdx), ...cycleEdges.slice(0, minIdx)];
            const sig = rotatedPids.join('->');
            if (!seenSignatures.has(sig)) {
              seenSignatures.add(sig);
              const summaryParts = rotatedEdges.map(
                (ce) => `${ce.fromName}(${ce.fromPid}) --[${ce.state}]--> ${ce.toName}(${ce.toPid})`
              );
              cycles.push({
                pids: rotatedPids,
                edges: rotatedEdges,
                summary: summaryParts.join(' ; ')
              });
            }
          }
        } else if (adjacency.has(e.toPid)) {
          dfs(e.toPid);
        }
        stack.pop();
      }
      onStack.delete(u);
    };

    dfs(startPid);
  }

  // Detect live Priority Inversion suspects from pidin snapshot
  const inversionSuspects = [];
  for (const e of waitEdges) {
    if ((e.state === 'REPLY' || e.state === 'SEND') && e.fromPrio >= highPrioThreshold && e.toPrio > 0 && e.toPrio < e.fromPrio) {
      inversionSuspects.push({
        clientPid: e.fromPid,
        clientName: e.fromName,
        clientPrio: e.fromPrio,
        serverPid: e.toPid,
        serverName: e.toName,
        serverPrio: e.toPrio,
        state: e.state,
        note: `High-priority thread ${e.fromName} (prio ${e.fromPrio}) is ${e.state}-blocked on lower-priority ${e.toName} (prio ${e.toPrio}).`
      });
    }
  }

  return {
    threadCount: threads.length,
    threads,
    waitEdges,
    deadlockCycles: cycles,
    inversionSuspects
  };
}

/**
 * Parse QNX SDP 8.0 `slog2info` output and classify Sev 0..7 faults.
 */
export function parseSlog2(text) {
  const lines = String(text || '').split(/\r?\n/);
  const entries = [];
  const severityCounts = { 0: 0, 1: 0, 2: 0, 3: 0, 4: 0, 5: 0, 6: 0, 7: 0 };

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i].trim();
    if (!raw || raw.startsWith('#') || raw.startsWith('---') || /^TIMESTAMP\s+/i.test(raw)) continue;

    // Supported formats:
    // 1) Jan 01 00:00:01.204  41001.1  rt_ipc  2  WCET_BREACH seq=4 ...
    // 2) 2026-12-03T13:00:01.204  41001  1  rt_ipc  2  WCET_BREACH ...
    // 3) Jan 01 00:00:01.204  41001  1  rt_ipc  Sev:2  WCET_BREACH ...
    let m = raw.match(
      /^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?|\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(\d+)(?:\.(\d+)|\s+(\d+))\s+(\S+)\s+(?:Sev:?)?([0-7])\s+(.*)$/i
    );
    if (!m) continue;

    const timestamp = m[1];
    const bufId = parseInt(m[2], 10);
    const instId = parseInt(m[3] || m[4] || '1', 10);
    const subsystem = m[5];
    const severity = parseInt(m[6], 10);
    const message = m[7].trim();

    const pidMatch = message.match(/\b(?:client_pid|pid)=(\d+)/i);
    const seqMatch = message.match(/\bseq=(\d+)/i);
    const rttMatch = message.match(/\brtt_us=(\d+(?:\.\d+)?)/i);

    severityCounts[severity] = (severityCounts[severity] || 0) + 1;

    entries.push({
      line: i + 1,
      timestamp,
      bufId,
      instId,
      subsystem,
      severity,
      severityName: SLOG2_SEVERITY_NAMES[severity] || `SEV${severity}`,
      message,
      isCritical: severity <= 2,
      extractedPid: pidMatch ? parseInt(pidMatch[1], 10) : bufId,
      extractedSeq: seqMatch ? parseInt(seqMatch[1], 10) : null,
      extractedRttUs: rttMatch ? parseFloat(rttMatch[1]) : null
    });
  }

  const criticalFaults = entries.filter((e) => e.isCritical);

  return {
    entryCount: entries.length,
    entries,
    severityCounts,
    criticalCount: criticalFaults.length,
    criticalFaults
  };
}

/**
 * Unified RTOS Telemetry Audit combining traceprinter, pidin, and slog2info.
 */
export function analyzeTelemetry({ traceText = '', pidinText = '', slog2Text = '', wcetUs = 500 } = {}) {
  const trace = parseTraceprinter(traceText, { wcetUs });
  const pidin = parsePidin(pidinText);
  const slog2 = parseSlog2(slog2Text);

  // Correlate slog2 Sev 0-2 faults with trace IPC breaches and pidin deadlocks
  const correlations = [];
  for (const fault of slog2.criticalFaults) {
    const matchedTx = fault.extractedSeq !== null
      ? trace.ipcTransactions.find((tx) => tx.seq === fault.extractedSeq)
      : null;
    const matchedDeadlock = pidin.deadlockCycles.find(
      (c) => c.pids.includes(fault.bufId) || (fault.extractedPid && c.pids.includes(fault.extractedPid))
    );

    if (matchedTx) {
      correlations.push({
        type: 'WCET_CORRELATION',
        severity: 'CRITICAL',
        slog2Line: fault.line,
        seq: matchedTx.seq,
        rttUs: matchedTx.rttUs,
        summary: `slog2 [${fault.severityName}] "${fault.subsystem}" correlates with IPC seq=${matchedTx.seq} (${matchedTx.clientProc} -> ${matchedTx.serverProc}, RTT ${matchedTx.rttUs} us > ${wcetUs} us WCET).`
      });
    } else if (matchedDeadlock) {
      correlations.push({
        type: 'DEADLOCK_CORRELATION',
        severity: 'CRITICAL',
        slog2Line: fault.line,
        cycle: matchedDeadlock.summary,
        summary: `slog2 [${fault.severityName}] "${fault.subsystem}" correlates with live pidin IPC Deadlock Cycle: ${matchedDeadlock.summary}.`
      });
    } else {
      correlations.push({
        type: 'SLOG2_FAULT',
        severity: fault.severity <= 1 ? 'CRITICAL' : 'HIGH',
        slog2Line: fault.line,
        summary: `slog2 [${fault.severityName}] (${fault.subsystem}): ${fault.message}`
      });
    }
  }

  const hasFail =
    pidin.deadlockCycles.length > 0 ||
    trace.priorityInversions.length > 0 ||
    trace.stats.breachCount > 0 ||
    slog2.criticalFaults.some((f) => f.severity <= 1);

  const hasWarn = !hasFail && (slog2.criticalCount > 0 || pidin.inversionSuspects.length > 0);
  const status = hasFail ? 'FAIL' : hasWarn ? 'WARN' : 'PASS';

  let score = 100;
  score -= pidin.deadlockCycles.length * 40;
  score -= Math.min(35, trace.priorityInversions.length * 25);
  score -= Math.min(25, trace.stats.breachCount * 15);
  score -= Math.min(20, slog2.criticalCount * 8);
  score = Math.max(0, score);

  return {
    status,
    score,
    wcetUs,
    trace,
    pidin,
    slog2,
    correlations
  };
}

/**
 * Generate a complete Markdown QNX 8.0 RTOS Audit Report for CI artifacts or engineers.
 */
export function generateAuditMarkdown({ mkifsResult = null, telemetryResult = null, targetName = 'QNX 8.0 Target' } = {}) {
  const lines = [];
  const overallFail =
    (mkifsResult && mkifsResult.counts.CRITICAL > 0) ||
    (telemetryResult && telemetryResult.status === 'FAIL');
  const overallStatus = overallFail ? 'FAIL' : 'PASS';

  lines.push(`# QNX-PULSE RTOS Verification & Hardening Audit Report`);
  lines.push(``);
  lines.push(`- **Target Profile:** ${targetName}`);
  lines.push(`- **Overall CI Gate:** **${overallStatus}**`);
  if (telemetryResult) {
    lines.push(`- **WCET Threshold:** ${telemetryResult.wcetUs} us`);
    lines.push(`- **Telemetry Health Score:** ${telemetryResult.score}/100 (${telemetryResult.status})`);
  }
  if (mkifsResult) {
    lines.push(`- **mkifs Security Score:** ${mkifsResult.score}/100 (${mkifsResult.status})`);
  }
  lines.push(``);

  if (telemetryResult) {
    const { trace, pidin, slog2, correlations } = telemetryResult;
    lines.push(`## 1. Synchronous IPC Latency & WCET Summary`);
    lines.push(``);
    lines.push(`| Metric | Value |`);
    lines.push(`| --- | --- |`);
    lines.push(`| IPC Round-Trips Analyzed | ${trace.stats.count} |`);
    lines.push(`| p50 Latency | ${trace.stats.p50Us} us |`);
    lines.push(`| p95 Latency | ${trace.stats.p95Us} us |`);
    lines.push(`| p99 Latency | ${trace.stats.p99Us} us |`);
    lines.push(`| Max Observed WCET | ${trace.stats.maxUs} us |`);
    lines.push(`| WCET Budget Breaches (> ${trace.stats.wcetUs} us) | ${trace.stats.breachCount} |`);
    lines.push(`| Priority Inversions Detected | ${trace.priorityInversions.length} |`);
    lines.push(``);

    if (trace.priorityInversions.length > 0) {
      lines.push(`### Priority Inversion Diagnostics`);
      lines.push(``);
      for (const inv of trace.priorityInversions) {
        lines.push(`- **IPC seq #${inv.seq}** (${inv.blockedStartUs} us -> ${inv.blockedEndUs} us, total delay **${inv.inversionDelayUs} us**):`);
        lines.push(`  - High-priority client \`${inv.clientProc}\` (PID ${inv.clientPid}, prio **${inv.clientPrio}**) blocked in \`REPLY\` on server \`${inv.serverProc}\` (PID ${inv.serverPid}, effective prio **${inv.serverEffectivePrio}**).`);
        if (inv.preemptorPid) {
          lines.push(`  - Medium-priority preemptor \`${inv.preemptorProc}\` (PID ${inv.preemptorPid}, prio **${inv.preemptorPrio}**) preempted the server for **${inv.preemptionUs} us**.`);
        }
        lines.push(`  - **Fix:** ${inv.remediation}`);
      }
      lines.push(``);
    }

    lines.push(`## 2. pidin Wait-For Deadlock Analysis`);
    lines.push(``);
    lines.push(`- Threads parsed: **${pidin.threadCount}** | Blocking IPC edges: **${pidin.waitEdges.length}** | Deadlock cycles: **${pidin.deadlockCycles.length}**`);
    if (pidin.deadlockCycles.length > 0) {
      lines.push(``);
      for (const c of pidin.deadlockCycles) {
        lines.push(`- **CRITICAL DEADLOCK CYCLE:** \`${c.summary}\``);
      }
    }
    if (pidin.inversionSuspects.length > 0) {
      lines.push(``);
      for (const s of pidin.inversionSuspects) {
        lines.push(`- **Inversion Suspect:** ${s.note}`);
      }
    }
    lines.push(``);

    lines.push(`## 3. slog2 Critical Fault Correlator (Sev 0-2)`);
    lines.push(``);
    lines.push(`- Total slog2 entries: **${slog2.entryCount}** | Critical faults (Sev 0-2): **${slog2.criticalCount}**`);
    if (correlations.length > 0) {
      lines.push(``);
      for (const corr of correlations) {
        lines.push(`- **[${corr.severity}]** ${corr.summary}`);
      }
    }
    lines.push(``);
  }

  if (mkifsResult) {
    lines.push(`## 4. QNX 8.0 mkifs Buildfile & secpol Hardening Audit`);
    lines.push(``);
    lines.push(`- Architecture: \`${mkifsResult.parsed.arch}\` | Kernel: \`${mkifsResult.parsed.kernel}\` | Findings: **${mkifsResult.totalFindings}** (Critical: ${mkifsResult.counts.CRITICAL}, High: ${mkifsResult.counts.HIGH}, Medium: ${mkifsResult.counts.MEDIUM})`);
    if (mkifsResult.findings.length > 0) {
      lines.push(``);
      lines.push(`| Rule | Severity | Line | Finding | Recommended Fix |`);
      lines.push(`| --- | --- | --- | --- | --- |`);
      for (const f of mkifsResult.findings) {
        lines.push(`| ${f.ruleId} | ${f.severity} | ${f.line} | ${f.title} | ${f.fix} |`);
      }
    } else {
      lines.push(``);
      lines.push(`All 10 QNX SDP 8.0 mkifs syntax, instrumentation, and least-privilege hardening checks passed.`);
    }
    lines.push(``);
  }

  return lines.join('\n');
}
