import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { run } from '../src/main.js';
import { compileWorkload } from './fixtures/native-workload.js';
import { recordProcessSession } from './fixtures/process-workload.js';

const sessionA = 'a1'.repeat(16);
const sessionB = 'b2'.repeat(16);
const sessionGap = 'c3'.repeat(16);

let root;
let store;
let workload;
let full;
let second;
let gapped;

async function invoke(...args) {
  return run(args);
}

before(async () => {
  root = await mkdtemp(join(tmpdir(), 'lensline-process-native-'));
  store = join(root, 'archive');
  workload = await compileWorkload(root);
  full = await recordProcessSession(root, workload, sessionA);
  second = await recordProcessSession(root, workload, sessionB);
  gapped = await recordProcessSession(root, workload, sessionGap, { dropParentMap: true });
});

after(async () => {
  await rm(root, { recursive: true, force: true });
});

test('real fork/exec batch session ingests with all generations and exit reasons', async () => {
  const receipt = await invoke('ingest', '--store', store,
    '--capture', full.capture, '--catalog', full.catalog, '--workload', full.workload);
  assert.equal(receipt.reused, false);
  assert.deepEqual(receipt.counts, {
    calls: 13, complete: 12, incomplete: 1, unresolved: 0, unresolvedComplete: 0,
  });
  assert.equal(receipt.coverage.state, 'qualified');
  assert.deepEqual(receipt.coverage.notices, [{ code: 'image-replaced', count: 1 }]);

  const showAll = await invoke('show', '--store', store, '--session', sessionA);
  assert.equal(showAll.processes.length, 5);
  assert.equal(showAll.mappingCount, 3);
  assert.equal(showAll.coverage.state, 'qualified');

  const page = await invoke('read', '--store', store, '--session', sessionA,
    '--view', 'processes', '--limit', '500');
  assert.equal(page.items.length, 5);
  const byKey = new Map(page.items.map(row => [row.key, row]));
  const parent = byKey.get(`${full.parentPid}:1`);
  assert.equal(parent.origin, 'implicit');
  assert.equal(parent.state, 'exited');
  assert.deepEqual(parent.endReason, { outcome: 'exit', exitCode: 0, signal: 0 });
  assert.equal(parent.directMappingCount, 1);

  const inheritedChild = page.items.find(row => row.ppid === full.parentPid
    && row.origin === 'fork' && row.state === 'exited' && row.callCount === 4);
  assert.ok(inheritedChild, 'forked child with four inherited calls');
  assert.equal(inheritedChild.inheritedMappingCount, 1);
  assert.equal(inheritedChild.inherited[0].digest, workload.variants[0].digest);
  assert.equal(inheritedChild.inherited[0].fromPid, full.parentPid);
  assert.equal(inheritedChild.inherited[0].fromGeneration, 1);
  assert.deepEqual(inheritedChild.endReason, { outcome: 'exit', exitCode: 0, signal: 0 });

  const replaced = page.items.find(row => row.state === 'replaced');
  assert.equal(replaced.generation, 1);
  assert.equal(replaced.callCount, 1);
  assert.equal(replaced.inheritedMappingCount, 1);
  assert.deepEqual(replaced.endReason, { outcome: 'replaced' });

  const execGen = byKey.get(`${replaced.pid}:2`);
  assert.equal(execGen.origin, 'exec');
  assert.equal(execGen.state, 'exited');
  assert.equal(execGen.directMappingCount, 1);
  assert.equal(execGen.inheritedMappingCount, 0);
  assert.equal(execGen.callCount, 4);
  assert.deepEqual(execGen.endReason, { outcome: 'exit', exitCode: 0, signal: 0 });
});

test('generation-scoped reads separate the replaced call from same-numbered new calls', async () => {
  const page = await invoke('read', '--store', store, '--session', sessionA,
    '--view', 'processes', '--limit', '500');
  const replaced = page.items.find(row => row.state === 'replaced');
  const pid = replaced.pid;

  const oldPage = await invoke('read', '--store', store, '--session', sessionA,
    '--view', 'calls', '--process', `${pid}:1`, '--limit', '500');
  assert.equal(oldPage.items.length, 1);
  const oldCall = oldPage.items[0];
  assert.equal(oldCall.call, 1);
  assert.equal(oldCall.status, 'image-replaced');
  assert.equal(oldCall.inclusiveNs, null);
  assert.equal(oldCall.pid, pid);
  assert.equal(oldCall.generation, 1);
  assert.equal(oldCall.resolution.provenance, 'inherited');
  assert.equal(oldCall.resolution.artifact, workload.variants[0].digest);
  assert.equal(oldCall.resolution.symbol.name, 'collect_mean');

  const newPage = await invoke('read', '--store', store, '--session', sessionA,
    '--view', 'calls', '--process', `${pid}:2`, '--limit', '500');
  assert.equal(newPage.items.length, 4);
  const reusedIdCall = newPage.items.find(call => call.call === 1);
  assert.equal(reusedIdCall.status, 'complete');
  assert.equal(reusedIdCall.generation, 2);
  assert.equal(reusedIdCall.resolution.provenance, 'direct');
  assert.equal(reusedIdCall.resolution.artifact, workload.variants[1].digest);
  assert.ok(BigInt(reusedIdCall.inclusiveNs) >= 0n);
  // The same call number in the old generation remains the interrupted one.
  assert.notEqual(oldCall.entrySeq, reusedIdCall.entrySeq);

  const both = await invoke('read', '--store', store, '--session', sessionA,
    '--view', 'calls', '--pid', String(pid), '--limit', '500');
  assert.equal(both.items.length, 5);
  assert.deepEqual([...new Set(both.items.map(call => call.generation))].sort(), [1, 2]);

  const scopedShow = await invoke('show', '--store', store, '--session', sessionA,
    '--process', `${pid}:2`);
  assert.deepEqual(scopedShow.scope, { pid, generation: 2, key: `${pid}:2` });
  assert.deepEqual(scopedShow.counts, {
    calls: 4, complete: 4, incomplete: 0, unresolved: 0, unresolvedComplete: 0,
  });
  assert.equal(scopedShow.coverage.state, 'complete');
  assert.deepEqual(scopedShow.metrics.map(row => [row.symbol, row.complete]), [
    ['calibrate', 3], ['collect_mean', 1],
  ]);
  assert.ok(scopedShow.metrics.every(row => row.artifact === workload.variants[1].digest));

  const oldShow = await invoke('show', '--store', store, '--session', sessionA,
    '--process', `${pid}:1`);
  assert.equal(oldShow.counts.incomplete, 1);
  assert.equal(oldShow.metrics.length, 1);
  assert.deepEqual(
    oldShow.metrics.map(row => [row.symbol, row.complete, row.incomplete]),
    [['collect_mean', 0, 1]],
  );
  assert.equal(oldShow.metrics[0].artifact, workload.variants[0].digest);
});

test('verify replays the process capture and compares the sealed snapshot exactly', async () => {
  const verified = await invoke('verify', '--store', store, '--session', sessionA,
    '--capture', full.capture, '--catalog', full.catalog);
  assert.equal(verified.status, 'verified-replay');
  assert.deepEqual(
    verified.artifacts.map(row => row.digest).sort(),
    [workload.variants[0].digest, workload.variants[1].digest].sort(),
  );
});

test('compare confines both sides to the exec generation and returns numeric deltas', async () => {
  await invoke('ingest', '--store', store,
    '--capture', second.capture, '--catalog', second.catalog, '--workload', second.workload);
  const pageA = await invoke('read', '--store', store, '--session', sessionA,
    '--view', 'processes', '--limit', '500');
  const pageB = await invoke('read', '--store', store, '--session', sessionB,
    '--view', 'processes', '--limit', '500');
  const execA = pageA.items.find(row => row.origin === 'exec');
  const execB = pageB.items.find(row => row.origin === 'exec');
  assert.notEqual(execA.pid, execB.pid); // OS assigned different pids in separate runs

  const comparison = await invoke('compare', '--store', store,
    '--baseline', sessionA, '--candidate', sessionB,
    '--baseline-process', `${execA.pid}:2`, '--candidate-process', `${execB.pid}:2`);
  assert.equal(comparison.baseline.scope.key, `${execA.pid}:2`);
  assert.equal(comparison.candidate.scope.key, `${execB.pid}:2`);
  assert.deepEqual(comparison.groups.map(group => [group.symbol, group.status]), [
    ['calibrate', 'comparable'],
    ['collect_mean', 'comparable'],
  ]);
  for (const group of comparison.groups) {
    assert.match(group.meanInclusiveDelta.numeratorNs, /^-?\d+$/u);
    assert.match(group.meanInclusiveDelta.denominator, /^\d+$/u);
  }

  const wholeSession = await invoke('compare', '--store', store,
    '--baseline', sessionA, '--candidate', sessionB);
  // Whole-session evidence spans two artifacts per logical symbol and carries
  // the replaced-call notice, so comparison must refuse a numeric difference.
  assert.ok(wholeSession.groups.length > 0);
  for (const group of wholeSession.groups) {
    assert.ok(['evidence-limited', 'ambiguous-identity'].includes(group.status));
    assert.equal(Object.hasOwn(group, 'meanInclusiveDelta'), false);
  }
});

test('a parent mapping gap separates unprovable inherited calls from direct loads', async () => {
  const receipt = await invoke('ingest', '--store', store,
    '--capture', gapped.capture, '--catalog', gapped.catalog, '--workload', gapped.workload);
  assert.equal(receipt.coverage.state, 'qualified');
  assert.equal(receipt.counts.calls, 13);
  assert.deepEqual([receipt.counts.unresolved, receipt.counts.unresolvedComplete], [5, 4]);
  const notices = new Map(receipt.coverage.notices.map(row => [row.code, row.count]));
  assert.equal(notices.get('inherited-unproven'), 5);
  assert.equal(notices.get('image-replaced'), 1);

  const calls = await invoke('read', '--store', store, '--session', sessionGap,
    '--view', 'calls', '--limit', '500');
  const unproven = calls.items.filter(call => call.resolution.status === 'inherited-unproven');
  assert.equal(unproven.length, 5);
  assert.ok(unproven.every(call => call.resolution.provenance === 'inherited-unproven'));
  const direct = calls.items.filter(call => call.resolution.provenance === 'direct');
  assert.equal(direct.length, 8); // four calls in the independent child + four in the exec worker
  assert.ok(direct.every(call => ['calibrate', 'collect_mean'].includes(call.resolution.symbol.name)));

  const diagnostics = await invoke('read', '--store', store, '--session', sessionGap,
    '--view', 'diagnostics', '--limit', '500');
  const inheritedChildPid = gapped.events.find(event => event.kind === 'fork').pid;
  assert.ok(diagnostics.items.some(row => row.code === 'inherited-unproven' && row.pid === inheritedChildPid));
  assert.ok(diagnostics.items.some(row => row.code === 'image-replaced'));
});

test('selector errors are reported as arguments before evidence reads', async () => {
  await assert.rejects(
    invoke('show', '--store', store, '--session', sessionA, '--process', 'not-a-key'),
    { code: 'ARGUMENTS' },
  );
  await assert.rejects(
    invoke('show', '--store', store, '--session', sessionA, '--process', '999:1'),
    { code: 'SCOPE_NOT_FOUND' },
  );
  const dedicated = await invoke('processes', '--store', store, '--session', sessionA,
    '--pid', String((await invoke('read', '--store', store, '--session', sessionA,
      '--view', 'processes', '--limit', '500')).items.find(row => row.state === 'replaced').pid));
  assert.equal(dedicated.view, 'processes');
  assert.equal(dedicated.items.length, 2);
  assert.deepEqual(dedicated.items.map(row => row.generation).sort(), [1, 2]);
});
