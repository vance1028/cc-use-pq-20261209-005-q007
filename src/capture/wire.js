import { createHash } from 'node:crypto';
import { requireEvidence } from '../errors.js';

export const MAGIC = Buffer.from('CTRC01\r\n');
export const HEADER_BYTES = 40;
export const FRAME_BYTES = 24;
export const TAG_BYTES = 16;
export const MAX_PAYLOAD = 64;
export const MAX_CAPTURE_BYTES = 64 * 1024 * 1024;
export const MAX_EVENTS = 250_000;
export const MAX_U64 = (1n << 64n) - 1n;
export const MAX_PID = 0xffffffff;

export const SESSION_ID = /^[a-f0-9]{32}$/u;
export const SHA256 = /^[a-f0-9]{64}$/u;

const DEFINITIONS = new Map([
  [1, { kind: 'map', bytes: 44, system: true }],
  [2, { kind: 'unmap', bytes: 4, system: true }],
  [3, { kind: 'enter', bytes: 12, system: false }],
  [4, { kind: 'exit', bytes: 4, system: false }],
  [5, { kind: 'loss', bytes: 4, system: false }],
  // Process lifecycle frames. The subject process identifier lives in the
  // frame header reserved u32 (offset 20); zero means an unattributed
  // single-process capture from the original format.
  [6, { kind: 'fork', bytes: 8, system: true }],
  [7, { kind: 'replace', bytes: 4, system: true }],
  [8, { kind: 'process-exit', bytes: 12, system: true }],
  [255, { kind: 'seal', bytes: 36, system: true }],
]);

const KIND_IDS = new Map(
  Array.from(DEFINITIONS, ([id, def]) => [def.kind, id]),
);

// Event names accepted by the writer beyond the canonical wire kinds.
const KIND_ALIASES = new Map([
  ['process-fork', 'fork'],
  ['spawn', 'fork'],
  ['birth', 'fork'],
  ['process-replace', 'replace'],
  ['exec', 'replace'],
  ['exec-replace', 'replace'],
  ['image-replace', 'replace'],
  ['execve', 'replace'],
  ['proc-exit', 'process-exit'],
  ['process-end', 'process-exit'],
  ['exit-process', 'process-exit'],
  ['process-exited', 'process-exit'],
  ['terminate', 'process-exit'],
]);

export function canonicalKind(kind) {
  return KIND_ALIASES.get(kind) ?? kind;
}

const LIFECYCLE_OP_KINDS = new Map([
  ['fork', 'fork'], ['spawn', 'fork'], ['birth', 'fork'], ['start', 'fork'],
  ['replace', 'replace'], ['exec', 'replace'], ['execve', 'replace'],
  ['exec-replace', 'replace'], ['image-replace', 'replace'],
  ['exit', 'process-exit'], ['quit', 'process-exit'], ['end', 'process-exit'],
  ['terminate', 'process-exit'], ['process-exit', 'process-exit'],
]);

/**
 * Resolve the canonical wire kind for an event. Besides direct kind names and
 * aliases, accepts a unified lifecycle event ({ kind: 'process', op: 'fork' })
 * used by some recorder front ends.
 */
export function resolveWireKind(event) {
  const direct = canonicalKind(event?.kind);
  if (KIND_IDS.has(direct)) return direct;
  if (event && (event.kind === 'process' || event.kind === 'lifecycle' || event.kind === 'process-event')) {
    const op = event.op ?? event.action ?? event.operation ?? event.phase;
    const mapped = LIFECYCLE_OP_KINDS.get(String(op ?? '').toLowerCase());
    if (mapped) return mapped;
  }
  return direct;
}

export function pidOf(event) {
  const value = event.pid ?? event.processId
    ?? (typeof event.process === 'number' ? event.process : undefined);
  return value === undefined ? 0 : Number(BigInt(value));
}

export function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

export function frameTag(bytes) {
  return createHash('sha256').update(bytes).digest().subarray(0, TAG_BYTES);
}

export function parseCaptureHeader(bytes) {
  requireEvidence(bytes.subarray(0, 8).equals(MAGIC), 'MAGIC', 'Invalid capture signature');
  requireEvidence(bytes.readUInt16LE(8) === 1, 'VERSION', 'Unsupported capture version');
  requireEvidence(
    bytes.readUInt16LE(10) === 0 && bytes.readUInt32LE(12) === HEADER_BYTES
      && bytes.readBigUInt64LE(32) === 0n,
    'HEADER', 'Invalid capture header fields',
  );
  const session = bytes.subarray(16, 32).toString('hex');
  requireEvidence(session !== '0'.repeat(32), 'SESSION', 'Capture session must be nonzero');
  return { session, version: 1, clock: 'monotonic-ns' };
}

export function parseFrameHeader(bytes, offset) {
  const length = bytes.readUInt32LE(0);
  const seq = bytes.readUInt32LE(4);
  const time = bytes.readBigUInt64LE(8);
  const lane = bytes.readUInt16LE(16);
  const pid = bytes.readUInt32LE(20);
  const def = DEFINITIONS.get(bytes[18]);
  const location = { offset, seq };
  requireEvidence(
    bytes[19] === 0,
    'FRAME_FLAGS', 'Reserved frame flags must be zero', location,
  );
  requireEvidence(def, 'KIND', 'Unknown capture frame kind', location);
  requireEvidence(
    length <= MAX_PAYLOAD && length === def.bytes,
    'FRAME_LENGTH', 'Unexpected payload size for frame kind', location,
  );
  requireEvidence(def.system === (lane === 0), 'LANE', 'Frame is on the wrong lane', location);
  return { length, seq, time, lane, pid, kind: def.kind, offset };
}

export function parsePayload(frame, payload) {
  const { kind, seq, time, lane, offset, pid } = frame;
  const event = {
    kind, seq, time, lane,
    ...(pid !== 0 ? { pid } : {}),
  };
  const location = { offset, seq };
  const id = payload.readUInt32LE(0);
  if (kind === 'seal') {
    return { ...event, count: id, digest: payload.subarray(4).toString('hex') };
  }
  // process-exit's first field is the exit code, which may legitimately be zero.
  requireEvidence(
    kind === 'process-exit' || id !== 0,
    'PAYLOAD', 'Frame identifier or loss count must be nonzero', location,
  );
  switch (kind) {
    case 'map':
      return {
        ...event,
        instance: id,
        artifact: payload.subarray(4, 36).toString('hex'),
        bias: payload.readBigUInt64LE(36),
      };
    case 'unmap':
      return { ...event, instance: id };
    case 'enter':
      return { ...event, call: id, pc: payload.readBigUInt64LE(4) };
    case 'exit':
      return { ...event, call: id };
    case 'loss':
      return { ...event, dropped: id };
    case 'fork': {
      const ppid = payload.readUInt32LE(0);
      const generation = payload.readUInt32LE(4);
      requireEvidence(
        pid !== 0 && ppid !== 0 && generation !== 0,
        'LIFECYCLE_PAYLOAD', 'Fork frame needs child pid, parent pid and generation', location,
      );
      return { ...event, ppid, generation };
    }
    case 'replace': {
      const generation = payload.readUInt32LE(0);
      requireEvidence(
        pid !== 0 && generation !== 0,
        'LIFECYCLE_PAYLOAD', 'Image replacement frame needs pid and a new generation', location,
      );
      return { ...event, generation };
    }
    case 'process-exit': {
      const exitCode = payload.readUInt32LE(0);
      const signal = payload.readUInt32LE(4);
      const generation = payload.readUInt32LE(8);
      requireEvidence(
        pid !== 0 && generation !== 0,
        'LIFECYCLE_PAYLOAD', 'Process exit frame needs a pid and generation', location,
      );
      return { ...event, exitCode, signal, generation };
    }
    default:
      throw new Error('Frame kind was not validated');
  }
}

export function makeHeader(session) {
  requireEvidence(SESSION_ID.test(session) && session !== '0'.repeat(32), 'SESSION', 'Invalid capture session');
  const bytes = Buffer.alloc(HEADER_BYTES);
  MAGIC.copy(bytes);
  bytes.writeUInt16LE(1, 8);
  bytes.writeUInt32LE(HEADER_BYTES, 12);
  Buffer.from(session, 'hex').copy(bytes, 16);
  return bytes;
}

function unsigned(value, max, label) {
  const valid = (typeof value === 'number' && Number.isSafeInteger(value))
    || typeof value === 'bigint';
  requireEvidence(
    valid && BigInt(value) >= 0n && BigInt(value) <= BigInt(max),
    'ENCODE', 'Out of range ' + label,
  );
  return value;
}

function positiveId(value, label) {
  const id = Number(unsigned(value, 0xffffffff, label));
  requireEvidence(id > 0, 'ENCODE', 'Expected a positive ' + label);
  return id;
}

function payloadFor(event, kindId) {
  const wireKind = resolveWireKind(event);
  const payload = Buffer.alloc(DEFINITIONS.get(kindId).bytes);
  switch (wireKind) {
    case 'map':
      payload.writeUInt32LE(positiveId(event.instance, 'mapping instance'));
      requireEvidence(SHA256.test(event.artifact), 'ENCODE', 'Expected artifact SHA-256');
      Buffer.from(event.artifact, 'hex').copy(payload, 4);
      payload.writeBigUInt64LE(BigInt(unsigned(event.bias, MAX_U64, 'load bias')), 36);
      break;
    case 'unmap':
      payload.writeUInt32LE(positiveId(event.instance, 'mapping instance'));
      break;
    case 'enter':
      payload.writeUInt32LE(positiveId(event.call, 'call identifier'));
      payload.writeBigUInt64LE(BigInt(unsigned(event.pc, MAX_U64, 'program counter')), 4);
      break;
    case 'exit':
      payload.writeUInt32LE(positiveId(event.call, 'call identifier'));
      break;
    case 'loss':
      payload.writeUInt32LE(positiveId(event.dropped, 'loss count'));
      break;
    case 'fork': {
      const ppid = event.ppid ?? event.parentPid ?? event.parent;
      const generation = event.generation ?? event.gen ?? event.incarnation ?? event.epoch ?? 1;
      payload.writeUInt32LE(positiveId(ppid, 'parent process identifier'), 0);
      payload.writeUInt32LE(positiveId(generation, 'process generation'), 4);
      break;
    }
    case 'replace': {
      const generation = event.generation ?? event.gen ?? event.incarnation ?? event.epoch;
      payload.writeUInt32LE(positiveId(generation, 'process generation'), 0);
      break;
    }
    case 'process-exit': {
      let exitCode = event.exitCode ?? event.code ?? event.status ?? 0;
      let signal = event.signal ?? event.signum ?? 0;
      if (event.reason && typeof event.reason === 'object') {
        exitCode = event.reason.code ?? event.reason.exitCode ?? exitCode;
        signal = event.reason.signal ?? event.reason.signum ?? signal;
      } else if (typeof event.reason === 'number') {
        exitCode = event.reason;
      }
      const generation = event.generation ?? event.gen ?? event.incarnation ?? event.epoch;
      payload.writeUInt32LE(Number(unsigned(exitCode, MAX_PID, 'exit code')), 0);
      payload.writeUInt32LE(Number(unsigned(signal, MAX_PID, 'signal number')), 4);
      payload.writeUInt32LE(positiveId(generation, 'process generation'), 8);
      break;
    }
    case 'seal':
      payload.writeUInt32LE(event.count);
      Buffer.from(event.digest, 'hex').copy(payload, 4);
      break;
  }
  return payload;
}

export function makeFrame(event, sequence) {
  const wireKind = resolveWireKind(event);
  const kindId = KIND_IDS.get(wireKind);
  requireEvidence(kindId, 'ENCODE', 'Unknown kind in capture writer');
  const def = DEFINITIONS.get(kindId);
  const lane = Number(unsigned(event.lane ?? 0, 0xffff, 'lane'));
  requireEvidence(def.system === (lane === 0), 'LANE', 'Frame is on the wrong lane');
  const time = BigInt(unsigned(event.time, MAX_U64, 'timestamp'));
  const pid = pidOf(event);
  requireEvidence(BigInt(pid) >= 0n && BigInt(pid) <= BigInt(MAX_PID), 'ENCODE', 'Process identifier out of range');
  if (wireKind === 'fork' || wireKind === 'replace' || wireKind === 'process-exit') {
    requireEvidence(pid > 0, 'ENCODE', 'Lifecycle frame needs a positive process identifier');
  }
  const payload = payloadFor(event, kindId);
  const frame = Buffer.alloc(FRAME_BYTES + payload.length + TAG_BYTES);
  frame.writeUInt32LE(payload.length, 0);
  frame.writeUInt32LE(sequence, 4);
  frame.writeBigUInt64LE(time, 8);
  frame.writeUInt16LE(lane, 16);
  frame[18] = kindId;
  frame.writeUInt32LE(pid, 20);
  payload.copy(frame, FRAME_BYTES);
  const dataLength = FRAME_BYTES + payload.length;
  frameTag(frame.subarray(0, dataLength)).copy(frame, dataLength);
  return frame;
}
