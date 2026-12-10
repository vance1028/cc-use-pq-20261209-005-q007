import { execFileSync } from 'node:child_process';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { encodeCapture } from '../../src/capture/reader.js';

const probeSource = fileURLToPath(new URL('./process_probe.c', import.meta.url));
const probeCache = new Map();

export async function compileProcessProbe(root) {
  const cached = probeCache.get(root);
  if (cached) return cached;
  const probe = join(root, 'process-probe');
  execFileSync('clang', ['-Wall', '-Wextra', '-Werror', probeSource, '-ldl', '-o', probe]);
  probeCache.set(root, probe);
  return probe;
}

function parseProcessTrace(stdout, variants) {
  const events = [];
  let parentPid = null;
  for (const line of stdout.trim().split('\n')) {
    if (!line) continue;
    const tokens = line.split(' ');
    const tag = tokens[0];
    const time = BigInt(tokens[1]);
    const pid = Number(tokens[2]);
    switch (tag) {
      case 'MAP': {
        const instance = Number(tokens[3]);
        const base = BigInt('0x' + tokens[4]);
        const variantIndex = Number(tokens[5]);
        const variant = variants[variantIndex];
        if (parentPid === null) parentPid = pid;
        events.push({ kind: 'map', time, pid, instance, bias: base, artifact: variant.digest });
        break;
      }
      case 'UNMAP':
        events.push({ kind: 'unmap', time, pid, instance: Number(tokens[3]) });
        break;
      case 'FORK':
        events.push({
          kind: 'fork', time, pid,
          ppid: Number(tokens[3]), generation: Number(tokens[4]),
        });
        break;
      case 'REPLACE':
        events.push({ kind: 'replace', time, pid, generation: Number(tokens[3]) });
        break;
      case 'EXITP':
        events.push({
          kind: 'process-exit', time, pid,
          generation: Number(tokens[3]), exitCode: Number(tokens[4]), signal: Number(tokens[5]),
        });
        break;
      case 'ENTER':
        events.push({
          kind: 'enter', time, pid, lane: Number(tokens[3]),
          call: Number(tokens[4]), pc: BigInt('0x' + tokens[5]),
        });
        break;
      case 'LEAVE':
        events.push({ kind: 'exit', time, pid, lane: Number(tokens[3]), call: Number(tokens[4]) });
        break;
      default:
        throw new Error('Unexpected process probe output line: ' + line);
    }
  }
  // The probe emits phases in write order and CLOCK_MONOTONIC never moves back;
  // normalize equal timestamps into stable record order for the transcript.
  events.sort((left, right) => (left.time < right.time ? -1 : left.time > right.time ? 1 : 0));
  return { events, parentPid };
}

export async function recordProcessSession(root, workload, session, options = {}) {
  const probe = await compileProcessProbe(root);
  const stdout = execFileSync(probe, [workload.variants[0].file, workload.variants[1].file], {
    encoding: 'utf8',
  });
  const { events, parentPid } = parseProcessTrace(stdout, workload.variants);
  const recorded = options.dropParentMap
    ? events.filter(event => !(event.kind === 'map' && event.pid === parentPid))
    : events;
  const capture = join(root, session + '.process.ctrc');
  await writeFile(capture, encodeCapture(session, recorded));
  return {
    capture,
    catalog: workload.catalog,
    workload: 'process-batch-v1',
    events: recorded,
    rawEvents: events,
    parentPid,
    probe,
  };
}
