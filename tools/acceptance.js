import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { compileWorkload, insertLoss, recordWorkload } from '../tests/fixtures/native-workload.js';
import { recordProcessSession } from '../tests/fixtures/process-workload.js';

const root = await mkdtemp(join(tmpdir(), 'lensline-acceptance-'));
const store = join(root, 'archive');
const goodA = '1'.repeat(32);
const goodB = '2'.repeat(32);
const gap = '3'.repeat(32);
const cli = (command, ...args) => JSON.parse(execFileSync(
  process.execPath, ['src/main.js', command, '--store', store, ...args], { encoding: 'utf8' },
));
const intake = input => [
  '--capture', input.capture, '--catalog', input.catalog, '--workload', input.workload,
];

try {
  const workload = await compileWorkload(root);
  const baseline = await recordWorkload(root, workload, 0, goodA);
  const candidate = await recordWorkload(root, workload, 1, goodB);
  const damaged = await recordWorkload(root, workload, 0, gap, insertLoss);
  assert.deepEqual(baseline.values, [108, 108]);
  assert.deepEqual(candidate.values, [116, 116]);

  const first = cli('ingest', ...intake(baseline));
  const second = cli('ingest', ...intake(candidate));
  const damagedResult = cli('ingest', ...intake(damaged));
  assert.equal(first.coverage.state, 'complete');
  assert.equal(second.coverage.state, 'complete');
  assert.equal(damagedResult.coverage.state, 'qualified');

  const retry = cli('ingest', ...intake(baseline));
  assert.equal(retry.reused, true);
  assert.equal(retry.digest, first.digest);
  const map = cli('read', '--session', goodA, '--view', 'mappings').items[0];
  assert.equal(BigInt(map.bias), baseline.events[0].bias);
  assert.equal(map.digest, workload.variants[0].digest);
  const calls = cli('read', '--session', goodA, '--view', 'calls').items;
  assert.equal(calls.length, 8);
  assert.equal(calls[1].resolution.symbol.name, 'calibrate');
  assert.equal(calls[1].parentSeq, calls[0].entrySeq);
  const children = calls.filter(call => call.parentSeq === calls[0].entrySeq);
  assert.equal(
    BigInt(calls[0].inclusiveNs) - BigInt(calls[0].exclusiveNs),
    children.reduce((total, call) => total + BigInt(call.inclusiveNs), 0n),
  );

  const validComparison = cli('compare', '--baseline', goodA, '--candidate', goodB);
  assert.deepEqual(validComparison.groups.map(group => group.status), ['comparable', 'comparable']);
  const qualifiedComparison = cli('compare', '--baseline', goodA, '--candidate', gap);
  assert.ok(qualifiedComparison.groups.every(group => group.status === 'evidence-limited'));
  const diagnoses = cli('read', '--session', gap, '--view', 'diagnostics').items;
  const partial = cli('read', '--session', gap, '--view', 'calls').items;
  assert.ok(diagnoses.some(row => row.code === 'reported-loss' && row.dropped === 3));
  assert.ok(partial.some(call => call.status === 'capture-loss' && call.inclusiveNs === null));
  assert.ok(partial.some(call => call.call === 20 && call.status === 'complete'));

  const broken = join(root, 'truncated.ctrc');
  await writeFile(broken, (await readFile(baseline.capture)).subarray(0, -5));
  const rejected = spawnSync(process.execPath, [
    'src/main.js', 'ingest', '--store', store, ...intake({ ...baseline, capture: broken }),
  ], { encoding: 'utf8' });
  assert.equal(rejected.status, 1);
  assert.equal(JSON.parse(rejected.stderr).code, 'TRUNCATED');
  assert.deepEqual(cli('list').sessions, [goodA, goodB, gap]);

  // Multi-process batch session: parent loads the release, forks children that
  // inherit the mapping, one child replaces its image by exec and reuses call
  // numbers, and the OS-level pid is reused across later generations.
  const procA = 'd1'.repeat(16);
  const procB = 'd2'.repeat(16);
  const procGap = 'd3'.repeat(16);
  const processFirst = await recordProcessSession(root, workload, procA);
  const processSecond = await recordProcessSession(root, workload, procB);
  const processGap = await recordProcessSession(root, workload, procGap, { dropParentMap: true });

  const processReceipt = cli('ingest', ...intake(processFirst));
  assert.deepEqual(processReceipt.counts, {
    calls: 13, complete: 12, incomplete: 1, unresolved: 0, unresolvedComplete: 0,
  });
  assert.equal(processReceipt.coverage.state, 'qualified');
  const processPages = cli('read', '--session', procA, '--view', 'processes', '--limit', '500');
  assert.equal(processPages.items.length, 5);
  const replacedGen = processPages.items.find(row => row.state === 'replaced');
  assert.ok(replacedGen);
  const execGenKey = `${replacedGen.pid}:2`;
  const scopedCalls = cli('read', '--session', procA, '--view', 'calls',
    '--process', execGenKey, '--limit', '500').items;
  assert.equal(scopedCalls.length, 4);
  assert.equal(scopedCalls.find(row => row.call === 1).resolution.artifact, workload.variants[1].digest);
  assert.equal(
    cli('show', '--session', procA, '--process', execGenKey).coverage.state, 'complete',
  );
  const oldGenCalls = cli('read', '--session', procA, '--view', 'calls',
    '--process', `${replacedGen.pid}:1`, '--limit', '500').items;
  assert.equal(oldGenCalls[0].status, 'image-replaced');
  assert.equal(oldGenCalls[0].inclusiveNs, null);

  cli('ingest', ...intake(processSecond));
  const secondPages = cli('read', '--session', procB, '--view', 'processes', '--limit', '500');
  const secondReplaced = secondPages.items.find(row => row.state === 'replaced');
  const processComparison = cli('compare', '--baseline', procA, '--candidate', procB,
    '--baseline-process', execGenKey,
    '--candidate-process', `${secondReplaced.pid}:2`);
  assert.deepEqual(processComparison.groups.map(group => group.status), ['comparable', 'comparable']);
  assert.ok(processComparison.groups.every(group => group.meanInclusiveDelta));

  const gapReceipt = cli('ingest', ...intake(processGap));
  assert.equal(gapReceipt.counts.unresolved, 5);
  assert.equal(gapReceipt.counts.unresolvedComplete, 4);
  const gapNotices = new Map(gapReceipt.coverage.notices.map(row => [row.code, row.count]));
  assert.equal(gapNotices.get('inherited-unproven'), 5);

  process.stdout.write(JSON.stringify({
    versions: workload.variants.map(variant => variant.digest),
    symbols: validComparison.groups.map(group => group.symbol),
    observedMean: { baseline: baseline.values[0], candidate: candidate.values[0] },
    cleanCalls: first.counts.complete,
    partialCalls: damagedResult.counts.incomplete,
    recoveredCalls: partial.filter(call => call.status === 'complete' && call.epoch === 1).length,
    suppressedComparisons: qualifiedComparison.groups.length,
    retryDigestMatched: retry.digest === first.digest,
    truncatedRejected: JSON.parse(rejected.stderr).code,
    processGenerations: processPages.items.length,
    processScopedComparable: processComparison.groups.length,
    processReplacedCalls: oldGenCalls.length,
    processGapUnproven: gapReceipt.counts.unresolved,
  }) + '\n');
} finally {
  await rm(root, { recursive: true, force: true });
}
