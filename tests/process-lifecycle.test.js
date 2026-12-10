import assert from 'node:assert/strict';
import { test } from 'node:test';
import { encodeCapture, readCapture } from '../src/capture/reader.js';
import { Replay } from '../src/replay/calls.js';
import { indexSymbols } from '../src/elf/image.js';
import { compareReports, projectMetrics } from '../src/report/metrics.js';
import { pageOf } from '../src/report/query.js';
import { parseProcessSelector, selectScope } from '../src/report/scope.js';
import { ProcessTimeline } from '../src/replay/processes.js';

const first = '1'.repeat(64);
const second = '2'.repeat(64);
const bias = 0x700000000000n;

function image(symbols) {
  return {
    type: 'shared',
    ranges: [{ start: 0x20n, end: 0x100n }],
    symbols: indexSymbols(symbols),
  };
}

const standard = [
  { name: 'collect', start: 0x20n, end: 0x40n },
  { name: 'calibrate', start: 0x48n, end: 0x60n },
];

function artifacts(symbols = standard) {
  return new Map([
    [first, { digest: first, component: 'probe', size: 300, image: image(symbols) }],
    [second, { digest: second, component: 'probe', size: 400, image: image(symbols) }],
  ]);
}

function runProcess(operations, catalog = artifacts()) {
  const replay = new Replay(catalog);
  let lastNs = 0n;
  for (const [index, [time, event]] of operations.entries()) {
    lastNs = BigInt(time);
    replay.accept({ ...event, seq: index + 1, time: lastNs });
  }
  const finished = replay.finish({
    session: '0f'.repeat(16), clock: 'monotonic-ns', events: operations.length, lastNs,
  });
  return projectMetrics(finished);
}

const mapP = (pid, instance, artifact = first, base = bias, generation) =>
  ({ kind: 'map', lane: 0, pid, ...(generation === undefined ? {} : { generation }), instance, artifact, bias: base });
const fork = (pid, ppid, generation = 1, extra = {}) =>
  ({ kind: 'fork', lane: 0, pid, ppid, generation, ...extra });
const replace = (pid, generation) => ({ kind: 'replace', lane: 0, pid, generation });
const exitProc = (pid, generation, exitCode = 0, signal = 0) =>
  ({ kind: 'process-exit', lane: 0, pid, generation, exitCode, signal });
const enterP = (pid, call, address = bias + 0x20n, lane = 1) =>
  ({ kind: 'enter', lane, pid, call, pc: address });
const leaveP = (pid, call, lane = 1) => ({ kind: 'exit', lane, pid, call });

test('process frames ride the frame header pid while legacy captures stay byte-shaped', async () => {
  const timed = (time, event) => ({ ...event, time: BigInt(time) });
  const events = [
    timed(0, mapP(100, 1)),
    timed(1, fork(200, 100, 1)),
    timed(2, enterP(200, 1)),
    timed(5, leaveP(200, 1)),
    timed(6, replace(200, 2)),
    timed(7, exitProc(200, 2, 0, 0)),
  ];
  const bytes = encodeCapture('0f'.repeat(16), events);
  assert.equal(bytes.readUInt32LE(40 + 20), 100); // first map frame pid in reserved u32
  const forkOffset = 40 + (24 + 44 + 16);
  assert.equal(bytes[forkOffset + 18], 6); // fork kind
  assert.equal(bytes.readUInt32LE(forkOffset + 20), 200);

  const decoded = [];
  await readCapture([bytes], { onEvent: event => decoded.push(event) });
  assert.deepEqual(decoded.map(event => [event.kind, event.pid]), [
    ['map', 100], ['fork', 200], ['enter', 200], ['exit', 200], ['replace', 200], ['process-exit', 200],
  ]);
  assert.deepEqual(decoded[1], { kind: 'fork', seq: 2, time: 1n, lane: 0, pid: 200, ppid: 100, generation: 1 });
  assert.equal(decoded[5].generation, 2);
  assert.equal(decoded[5].exitCode, 0);

  const legacy = encodeCapture('0f'.repeat(16), [
    { kind: 'map', time: 100n, instance: 7, artifact: first, bias },
    { kind: 'enter', time: 105n, lane: 3, call: 42, pc: bias + 0x23n },
  ]);
  assert.equal(legacy.readUInt32LE(40 + 20), 0);
  const legacyDecoded = [];
  await readCapture([legacy], { onEvent: event => legacyDecoded.push(event) });
  assert.deepEqual(Object.keys(legacyDecoded[0]), ['kind', 'seq', 'time', 'lane', 'instance', 'artifact', 'bias']);
});

test('fork inheritance is proved by the parent relation and frozen at fork time', () => {
  const report = runProcess([
    [0, mapP(100, 1, first)],
    [1, fork(200, 100, 1)],
    [2, enterP(200, 1, bias + 0x20n)],
    [3, enterP(200, 2, bias + 0x48n)],
    [5, leaveP(200, 2)],
    [7, leaveP(200, 1)],
    // Parent loads a different artifact AFTER the fork and changes its own state.
    [8, mapP(100, 2, second, bias + 0x1000n)],
    [9, { kind: 'unmap', lane: 0, pid: 100, instance: 1 }],
    [10, exitProc(200, 1, 0)],
    [11, exitProc(100, 1, 0)],
  ]);
  const child = report.processes.find(row => row.key === '200:1');
  assert.equal(child.origin, 'fork');
  assert.equal(child.ppid, 100);
  assert.equal(child.parentGeneration, 1);
  assert.equal(child.state, 'exited');
  assert.deepEqual(child.endReason, { outcome: 'exit', exitCode: 0, signal: 0 });
  assert.deepEqual(child.inherited.map(row => [row.instance, row.digest, row.fromPid, row.fromGeneration]),
    [[1, first, 100, 1]]);
  assert.equal(child.inherited[0].ranges[0].start, '0x700000000020');

  const [collect, calibrate] = report.calls.filter(call => call.pid === 200);
  assert.equal(collect.resolution.status, 'resolved');
  assert.equal(collect.resolution.provenance, 'inherited');
  assert.equal(collect.resolution.artifact, first);
  assert.equal(collect.resolution.symbol.name, 'collect');
  assert.deepEqual(collect.resolution.lineage, { pid: 100, generation: 1, instance: 1 });
  assert.deepEqual(collect.resolution.inheritedFrom, { pid: 100, generation: 1 });
  assert.equal(calibrate.resolution.symbol.name, 'calibrate');
  // The parent's post-fork unmap of instance 1 must not invalidate the child.
  assert.equal(collect.status, 'complete');
  assert.equal(calibrate.status, 'complete');
  assert.deepEqual(report.diagnostics, []);
  // The parent's own mapping row records its later unload (frame seq 8).
  const parentMap = report.mappings.find(row => row.pid === 100 && row.instance === 1);
  assert.equal(parentMap.unloadSeq, 8);
  assert.equal(report.coverage.state, 'complete');
});

test('a child-owned map is a definite independent load distinct from inheritance', () => {
  const report = runProcess([
    [0, fork(200, 100, 1)], // parent mapping records missing: gap
    [1, enterP(200, 1, bias + 0x20n)],
    [2, leaveP(200, 1)],
    [3, exitProc(200, 1, 1)],
    [4, fork(300, 100, 1)],
    [5, mapP(300, 1, first)],
    [6, enterP(300, 1, bias + 0x48n)],
    [8, leaveP(300, 1)],
    [9, exitProc(300, 1, 0)],
  ]);
  const [gapped, direct] = report.calls;
  assert.equal(gapped.resolution.status, 'inherited-unproven');
  assert.equal(gapped.resolution.provenance, 'inherited-unproven');
  assert.equal(gapped.status, 'complete'); // timing still recorded, attribution withheld
  assert.equal(direct.resolution.status, 'resolved');
  assert.equal(direct.resolution.provenance, 'direct');
  assert.equal(direct.resolution.artifact, first);
  assert.equal(direct.resolution.symbol.name, 'calibrate');
  assert.deepEqual(report.diagnostics.map(d => d.code), ['inherited-unproven']);
  assert.equal(report.counts.unresolved, 1);
  assert.equal(report.counts.unresolvedComplete, 1);
  assert.equal(report.metrics.length, 1); // only the direct load feeds metrics
  assert.equal(report.metrics[0].symbol, 'calibrate');
  assert.equal(report.coverage.state, 'qualified');
});

test('replacement closes the old generation calls and same-numbered records start fresh', () => {
  const report = runProcess([
    [0, mapP(200, 1, first)],
    [1, enterP(200, 1, bias + 0x20n)], // call 1 open in generation 1
    [2, replace(200, 2)],
    [3, mapP(200, 1, second)],       // new image evidence from scratch (same instance id)
    [4, enterP(200, 1, bias + 0x20n)], // same call number in generation 2
    [8, leaveP(200, 1)],
    [9, exitProc(200, 2, 0)],
  ]);
  const [oldCall, newCall] = report.calls;
  assert.deepEqual([oldCall.pid, oldCall.generation, oldCall.call, oldCall.status, oldCall.inclusiveNs],
    [200, 1, 1, 'image-replaced', null]);
  assert.equal(oldCall.resolution.provenance, 'direct'); // gen1 owned the A map
  assert.deepEqual([newCall.pid, newCall.generation, newCall.call, newCall.status, newCall.inclusiveNs],
    [200, 2, 1, 'complete', '4']);
  assert.equal(newCall.resolution.artifact, second);
  const [oldGen, newGen] = report.processes;
  assert.equal(oldGen.key, '200:1');
  assert.equal(oldGen.state, 'replaced');
  assert.deepEqual(oldGen.endReason, { outcome: 'replaced' });
  assert.equal(newGen.key, '200:2');
  assert.equal(newGen.origin, 'exec');
  assert.equal(newGen.state, 'exited');
  assert.equal(newGen.inheritedMappingCount, 0);
  assert.equal(report.diagnostics.some(d => d.code === 'image-replaced' && d.generation === 1), true);
});

test('PID reuse keeps each run generation queryable with its exit reason and details', () => {
  const report = runProcess([
    [0, mapP(100, 1, first)],
    [1, fork(200, 100, 1)],
    [2, enterP(200, 1, bias + 0x20n)],
    [4, leaveP(200, 1)],
    [5, exitProc(200, 1, 7)],
    // OS recycles pid 200 for a later verification run.
    [6, fork(200, 100, 2)],
    [7, enterP(200, 9, bias + 0x48n)],
    [9, leaveP(200, 9)],
    [10, { kind: 'process-exit', lane: 0, pid: 200, generation: 2, exitCode: 0, signal: 9 }],
  ]);
  const firstRun = selectScope(report, { pid: 200, generation: 1 });
  assert.equal(firstRun.scope.key, '200:1');
  assert.deepEqual(firstRun.processes[0].endReason, { outcome: 'exit', exitCode: 7, signal: 0 });
  assert.equal(firstRun.calls.length, 1);
  assert.equal(firstRun.calls[0].call, 1);
  const reused = selectScope(report, { pid: 200, generation: 2 });
  assert.deepEqual(reused.processes[0].endReason, { outcome: 'signal', exitCode: 0, signal: 9 });
  assert.equal(reused.calls[0].call, 9);
  assert.equal(reused.calls[0].resolution.symbol.name, 'calibrate');
  assert.throws(() => selectScope(report, { pid: 200 }), { code: 'SCOPE_AMBIGUOUS' });
  assert.throws(() => selectScope(report, { pid: 999, generation: 1 }), { code: 'SCOPE_NOT_FOUND' });
});

test('lifecycle contradictions are rejected as evidence errors', () => {
  assert.throws(() => runProcess([
    [0, fork(200, 100, 1)],
    [1, fork(200, 100, 2)], // same child pid still alive
  ]), { code: 'LIFECYCLE_CONFLICT' });
  assert.throws(() => runProcess([
    [0, replace(200, 2)], // no live generation
  ]), { code: 'LIFECYCLE_ORDER' });
  assert.throws(() => runProcess([
    [0, mapP(200, 1)],
    [1, exitProc(200, 1, 0)],
    [2, exitProc(200, 1, 0)], // already ended
  ]), { code: 'LIFECYCLE_ORDER' });
  assert.throws(() => runProcess([
    [0, fork(200, 100, 1, { parentGeneration: 7 })], // unknown parent generation
  ]), { code: 'LIFECYCLE_PARENT' });
  assert.throws(() => runProcess([
    [0, mapP(200, 1)],
    [1, replace(200, 1)], // ordinal must advance
  ]), { code: 'LIFECYCLE_GENERATION' });
});

test('scope projection recomputes counts and metrics only inside the generation', () => {
  const report = runProcess([
    [0, mapP(100, 1, first)],
    [1, fork(200, 100, 1)],
    [2, enterP(200, 1, bias + 0x20n)], [4, leaveP(200, 1)],
    [5, exitProc(200, 1, 0)],
    [6, fork(300, 100, 1)],
    [7, mapP(300, 1, second, bias + 0x10000n)],
    [8, enterP(300, 1, bias + 0x10020n)], [12, leaveP(300, 1)],
    [13, exitProc(300, 1, 0)],
  ]);
  const scoped = selectScope(report, { pid: 300, generation: 1 });
  assert.equal(scoped.counts.calls, 1);
  assert.equal(scoped.metrics[0].artifact, second);
  assert.equal(scoped.coverage.state, 'complete');
  const page = pageOf({ report: scoped, digest: 'd' }, 'calls', { limit: 50 });
  assert.equal(page.items.length, 1);
  const processPage = pageOf({ report, digest: 'd' }, 'processes', { scope: { pid: 200 }, limit: 50 });
  assert.deepEqual(processPage.items.map(row => row.key), ['200:1']);
  assert.equal(processPage.nextAfter, null);
  assert.throws(() => pageOf({ report, digest: 'd' }, 'processes', { lane: 1 }), { code: 'QUERY' });
});

test('compare can be confined to one process generation on each side', () => {
  const baseline = runProcess([
    [0, mapP(200, 1, first)],
    [1, enterP(200, 1, bias + 0x20n)], [11, leaveP(200, 1)],
    [12, exitProc(200, 1, 0)],
  ]);
  const candidate = runProcess([
    [0, mapP(200, 1, second)],
    [1, enterP(200, 1, bias + 0x20n)], [6, leaveP(200, 1)],
    [7, exitProc(200, 1, 0)],
  ]);
  const left = selectScope(baseline, { pid: 200, generation: 1 });
  const right = selectScope(candidate, { pid: 200, generation: 1 });
  const comparison = compareReports(left, right);
  assert.equal(comparison.baseline.scope.key, '200:1');
  assert.equal(comparison.candidate.scope.key, '200:1');
  const group = comparison.groups.find(row => row.symbol === 'collect');
  assert.equal(group.status, 'comparable');
  assert.deepEqual(group.meanInclusiveDelta, { numeratorNs: '-5', denominator: '1' });
});

test('selector parsing accepts pid and pid:generation forms', () => {
  assert.deepEqual(parseProcessSelector('200'), { pid: 200 });
  assert.deepEqual(parseProcessSelector('200:2'), { pid: 200, generation: 2 });
  assert.equal(parseProcessSelector(undefined), null);
  assert.throws(() => parseProcessSelector('abc'), { code: 'ARGUMENTS' });
  assert.throws(() => parseProcessSelector('0:1'), { code: 'ARGUMENTS' });
  assert.throws(() => parseProcessSelector('200:0'), { code: 'ARGUMENTS' });
});

test('a unified process event shape with op aliases encodes and replays', async () => {
  const events = [
    { kind: 'process', op: 'fork', time: 1n, pid: 200, ppid: 100, generation: 1 },
    { kind: 'process', op: 'exit', time: 2n, pid: 200, generation: 1, reason: { code: 4, signal: 0 } },
  ];
  const bytes = encodeCapture('0f'.repeat(16), events);
  const decoded = [];
  await readCapture([bytes], { onEvent: event => decoded.push(event) });
  assert.equal(decoded[0].kind, 'fork');
  assert.equal(decoded[0].ppid, 100);
  assert.equal(decoded[1].kind, 'process-exit');
  assert.equal(decoded[1].exitCode, 4);

  const replay = new Replay(artifacts());
  for (const [index, event] of events.entries()) {
    replay.accept({ ...event, seq: index + 1 });
  }
  const report = projectMetrics(replay.finish({
    session: '0f'.repeat(16), clock: 'monotonic-ns', events: events.length, lastNs: 2n,
  }));
  assert.deepEqual(report.processes.find(row => row.key === '200:1').endReason,
    { outcome: 'exit', exitCode: 4, signal: 0 });
});

test('the processes module entry point and field aliases drive the same engine', () => {
  const replay = new ProcessTimeline(artifacts());
  const operations = [
    [0, { kind: 'map', lane: 0, processId: 100, instance: 1, artifact: first, bias }],
    [1, { kind: 'process-fork', lane: 0, pid: 200, parentPid: 100, gen: 1 }],
    [2, { kind: 'enter', lane: 1, pid: 200, call: 1, pc: bias + 0x20n }],
    [4, { kind: 'exit', lane: 1, pid: 200, call: 1 }],
    [5, { kind: 'process-exited', lane: 0, pid: 200, generation: 1, code: 0, signal: 0 }],
  ];
  let lastNs = 0n;
  for (const [index, [time, event]] of operations.entries()) {
    lastNs = BigInt(time);
    replay.accept({ ...event, seq: index + 1, time: lastNs });
  }
  const report = projectMetrics(replay.finish({
    session: '0f'.repeat(16), clock: 'monotonic-ns', events: operations.length, lastNs,
  }));
  assert.equal(report.mode, 'process');
  assert.equal(report.processes.find(row => row.key === '200:1').ppid, 100);
  assert.equal(report.calls[0].resolution.provenance, 'inherited');
  assert.equal(report.calls[0].status, 'complete');
  assert.deepEqual(report.processes.find(row => row.key === '200:1').endReason,
    { outcome: 'exit', exitCode: 0, signal: 0 });
});
