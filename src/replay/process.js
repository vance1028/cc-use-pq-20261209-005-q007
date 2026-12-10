import { requireEvidence } from '../errors.js';
import { MAX_U64, resolveWireKind } from '../capture/wire.js';
import { symbolsAt, upperBound } from '../elf/image.js';
import { addressText } from './mappings.js';
import { Lane } from './lane.js';

const MAX_LANES_PER_GENERATION = 2048;
const MAX_DEPTH = 512;
const MAX_GENERATIONS = 4096;
const MAX_ACTIVE_MAPS_PER_GENERATION = 512;
const MAX_MAPPING_ROWS = 8192;
const MAX_ADDRESS_HINTS = 8;

export const generationKey = (pid, generation) => `${pid}:${generation}`;

/**
 * Accept the small set of field spellings the lab instrumentation and other
 * callers use for process identity; the wire reader already produces the
 * canonical names.
 */
export function normalizeProcessEvent(event) {
  if (!event || typeof event !== 'object') return event;
  const out = { ...event };
  if (out.pid === undefined && out.processId !== undefined) out.pid = out.processId;
  if (out.pid === undefined && typeof out.process === 'number') out.pid = out.process;
  if (out.kind === 'fork') {
    if (out.ppid === undefined) out.ppid = out.parentPid ?? out.parent;
    if (out.generation === undefined) {
      out.generation = out.gen ?? out.incarnation ?? out.runGeneration ?? out.epoch;
    }
  } else if (out.kind === 'replace') {
    if (out.generation === undefined) {
      out.generation = out.gen ?? out.incarnation ?? out.runGeneration ?? out.epoch;
    }
  } else if (out.kind === 'process-exit') {
    if (out.generation === undefined) {
      out.generation = out.gen ?? out.incarnation ?? out.runGeneration ?? out.epoch;
    }
    if (out.reason && typeof out.reason === 'object') {
      if (out.exitCode === undefined) out.exitCode = out.reason.code ?? out.reason.exitCode ?? 0;
      if (out.signal === undefined) out.signal = out.reason.signal ?? out.reason.signum ?? 0;
    } else {
      if (out.exitCode === undefined) out.exitCode = out.code ?? out.status ?? (typeof out.reason === 'number' ? out.reason : 0);
      if (out.signal === undefined) out.signal = out.signum ?? 0;
    }
  }
  return out;
}

function serializeRange(range) {
  return { start: addressText(range.start), end: addressText(range.end) };
}

/**
 * The executable address ranges visible inside one process generation.
 *
 * Ranges loaded by the generation itself are "direct". Ranges copied from the
 * parent's active scope at fork time are a frozen inheritance snapshot: later
 * load/unload events in the parent never reach this scope, and unmap events in
 * the child only remove the child's copy.
 */
export class GenerationScope {
  constructor(artifacts, generation) {
    this.artifacts = artifacts;
    this.generation = generation;
    this.records = new Map();   // direct mapping instance -> record
    this.active = new Map();    // direct instance -> { record, artifact, bias }
    this.inherited = new Map(); // inherited instance -> descriptor
    this.ranges = [];           // sorted visible ranges with provenance
  }

  #sortRanges() {
    this.ranges.sort((a, b) =>
      a.start < b.start ? -1 : a.start > b.start ? 1 : 0);
  }

  #addRanges(added) {
    this.ranges = [...this.ranges, ...added];
    this.#sortRanges();
    for (let index = 1; index < this.ranges.length; index += 1) {
      requireEvidence(
        this.ranges[index - 1].end <= this.ranges[index].start,
        'MAP_OVERLAP', 'Two active executable ranges overlap inside one process generation',
        { pid: this.generation.pid, generation: this.generation.generation,
          instance: this.ranges[index].instance, seq: this.generation.lastSeq },
      );
    }
  }

  applyLoad(event) {
    const { instance, artifact: digest, bias, seq } = event;
    const location = { instance, seq, pid: this.generation.pid, generation: this.generation.generation };
    requireEvidence(!this.records.has(instance), 'MAP_REUSE', 'Mapping identifier was previously used in this process generation', location);
    requireEvidence(
      this.active.size + this.inherited.size < MAX_ACTIVE_MAPS_PER_GENERATION,
      'MAP_LIMIT', 'Excess active mappings in a process generation', location,
    );
    const artifact = this.artifacts.get(digest);
    requireEvidence(artifact, 'ARTIFACT_MISSING', 'Mapping has no verified ELF artifact', { ...location, artifact: digest });
    requireEvidence(
      artifact.image.type !== 'executable' || bias === 0n,
      'MAP_BIAS', 'A fixed-address executable needs a zero load bias', location,
    );
    const added = artifact.image.ranges.map(range => {
      const start = bias + range.start;
      const end = bias + range.end;
      requireEvidence(end <= MAX_U64 + 1n, 'MAP_RANGE', 'Relocated code exceeds the address space', location);
      return {
        start, end, instance, bias, digest,
        sourcePid: this.generation.pid,
        sourceGeneration: this.generation.generation,
        viaPid: null, viaGeneration: null,
      };
    });
    const record = {
      instance,
      digest,
      component: artifact.component,
      artifactSize: artifact.size,
      bias,
      loadSeq: seq,
      loadNs: event.time,
      unloadSeq: null,
      unloadNs: null,
      ranges: added.map(({ start, end }) => ({ start, end })),
    };
    this.records.set(instance, record);
    this.active.set(instance, { record, artifact, bias });
    this.#addRanges(added);
    return record;
  }

  applyUnload(event) {
    const { instance, seq } = event;
    const direct = this.active.get(instance);
    if (direct) {
      direct.record.unloadSeq = seq;
      direct.record.unloadNs = event.time;
      this.active.delete(instance);
      this.ranges = this.ranges.filter(range => !(range.instance === instance && range.viaPid === null));
      this.#sortRanges();
      return 'direct';
    }
    const inherited = this.inherited.get(instance);
    requireEvidence(inherited, 'MAP_UNKNOWN', 'Unloading a mapping that is not active in this process generation',
      { instance, seq, pid: this.generation.pid, generation: this.generation.generation });
    inherited.childUnloadSeq = seq;
    inherited.childUnloadNs = event.time;
    this.ranges = this.ranges.filter(range =>
      !(range.instance === instance && range.viaPid === inherited.fromPid
        && range.viaGeneration === inherited.fromGeneration));
    this.#sortRanges();
    return 'inherited';
  }

  /** Freeze the parent's currently visible ranges into this generation. */
  inheritFrom(parentScope, parent) {
    const snapshot = parentScope.snapshot();
    for (const item of snapshot) {
      const descriptor = {
        instance: item.instance,
        digest: item.digest,
        component: item.component,
        artifactSize: item.artifactSize,
        bias: item.bias,
        loadSeq: item.loadSeq,
        loadNs: item.loadNs,
        fromPid: parent.pid,
        fromGeneration: parent.generation,
        childUnloadSeq: null,
        childUnloadNs: null,
        ranges: item.ranges.map(range => ({ ...range })),
      };
      this.inherited.set(item.instance, descriptor);
      const added = item.ranges.map(range => ({
        start: range.start,
        end: range.end,
        instance: item.instance,
        bias: item.bias,
        digest: item.digest,
        sourcePid: item.sourcePid,
        sourceGeneration: item.sourceGeneration,
        viaPid: parent.pid,
        viaGeneration: parent.generation,
      }));
      this.#addRanges(added);
    }
    return snapshot.length;
  }

  snapshot() {
    const direct = [...this.active.values()].map(({ record, bias }) => ({
      instance: record.instance,
      digest: record.digest,
      component: record.component,
      artifactSize: record.artifactSize,
      bias,
      loadSeq: record.loadSeq,
      loadNs: record.loadNs,
      sourcePid: this.generation.pid,
      sourceGeneration: this.generation.generation,
      ranges: record.ranges.map(range => ({ ...range })),
    }));
    const inherited = [...this.inherited.values()]
      .filter(item => item.childUnloadSeq === null)
      .map(item => ({
        instance: item.instance,
        digest: item.digest,
        component: item.component,
        artifactSize: item.artifactSize,
        bias: item.bias,
        loadSeq: item.loadSeq,
        loadNs: item.loadNs,
        sourcePid: item.sourcePid ?? item.fromPid,
        sourceGeneration: item.sourceGeneration ?? item.fromGeneration,
        ranges: item.ranges.map(range => ({ ...range })),
      }));
    return [...direct, ...inherited];
  }

  resolve(pc) {
    const i = upperBound(this.ranges, pc) - 1;
    const range = this.ranges[i];
    if (!range || pc >= range.end) return null;
    const artifact = this.artifacts.get(range.digest);
    const offset = pc - range.bias;
    const candidates = artifact ? symbolsAt(artifact.image, offset) : [];
    const identity = {
      instance: range.instance,
      artifact: range.digest,
      component: artifact?.component ?? null,
      offset: addressText(offset),
      provenance: range.viaPid === null ? 'direct' : 'inherited',
      lineage: { pid: range.sourcePid, generation: range.sourceGeneration, instance: range.instance },
    };
    if (range.viaPid !== null) {
      identity.inheritedFrom = { pid: range.viaPid, generation: range.viaGeneration };
    }
    const describe = ({ name, start, end }) => ({
      name,
      start: addressText(start),
      end: addressText(end),
    });
    if (candidates.length === 1) return { ...identity, status: 'resolved', symbol: describe(candidates[0]) };
    if (candidates.length === 0) return { ...identity, status: 'no-symbol' };
    return {
      ...identity,
      status: 'ambiguous',
      count: candidates.length,
      candidates: candidates.slice(0, 12).map(describe),
    };
  }

  inheritedRecords() {
    return [...this.inherited.values()].map(item => ({
      instance: item.instance,
      digest: item.digest,
      component: item.component,
      artifactSize: item.artifactSize,
      bias: addressText(item.bias),
      loadSeq: item.loadSeq,
      loadNs: item.loadNs?.toString() ?? null,
      childUnloadSeq: item.childUnloadSeq,
      childUnloadNs: item.childUnloadNs?.toString() ?? null,
      fromPid: item.fromPid,
      fromGeneration: item.fromGeneration,
      ranges: item.ranges.map(serializeRange),
    }));
  }
}

class Generation {
  constructor(init) {
    this.pid = init.pid;
    this.generation = init.generation;
    this.key = generationKey(this.pid, this.generation);
    this.origin = init.origin; // 'fork' | 'exec' | 'implicit'
    this.ppid = init.ppid ?? null;
    this.parentGeneration = init.parentGeneration ?? null;
    this.born = init.born ?? null;   // lifecycle frame that started the generation
    this.start = init.start ?? init.born ?? null;
    this.endSeq = null;
    this.endNs = null;
    this.endReason = null;          // { outcome, ... }
    this.lastSeq = init.born?.seq ?? 0;
    this.scope = new GenerationScope(init.artifacts, this);
    this.lanes = new Map();
  }

  lane(id) {
    let lane = this.lanes.get(id);
    if (!lane) {
      requireEvidence(this.lanes.size < MAX_LANES_PER_GENERATION, 'LANE_LIMIT', 'Excess capture lanes in a process generation',
        { pid: this.pid, generation: this.generation, lane: id });
      lane = new Lane(id, { pid: this.pid, generation: this.generation });
      this.lanes.set(id, lane);
    }
    return lane;
  }
}

export class ProcessReplay {
  #artifacts;
  #generations = new Map();   // key -> Generation
  #byPid = new Map();        // pid -> Generation[] in ordinal order
  #active = new Map();       // pid -> current live Generation
  #calls = [];
  #diagnostics = [];
  #mappingEntries = [];       // { pid, generation, record } direct load rows
  #knownRanges = [];          // every direct load range ever seen, for address hints

  constructor(artifacts) {
    this.#artifacts = artifacts;
  }

  #diagnose(event, code, details = {}, gen = null) {
    this.#diagnostics.push({
      code,
      seq: event.seq,
      lane: event.lane,
      ...(gen ? { pid: gen.pid, generation: gen.generation } : {}),
      ...details,
    });
  }

  #pushGeneration(gen) {
    requireEvidence(this.#generations.size < MAX_GENERATIONS, 'PROCESS_LIMIT', 'Excess process generations in one capture',
      { pid: gen.pid });
    this.#generations.set(gen.key, gen);
    let list = this.#byPid.get(gen.pid);
    if (!list) {
      list = [];
      this.#byPid.set(gen.pid, list);
    }
    list.push(gen);
  }

  #createImplicit(pid, generation, event) {
    const existing = this.#generations.get(generationKey(pid, generation));
    if (existing) return existing;
    const gen = new Generation({
      pid, generation, origin: 'implicit', artifacts: this.#artifacts,
      born: { seq: event?.seq ?? 0, time: event?.time ?? 0n },
      start: { seq: event?.seq ?? 0, time: event?.time ?? 0n },
    });
    this.#pushGeneration(gen);
    if (!this.#active.has(pid)) this.#active.set(pid, gen);
    return gen;
  }

  #genForDataEvent(event) {
    if (event.pid === undefined) {
      return this.#createImplicit(0, 1, event);
    }
    if (event.generation !== undefined) {
      const exact = this.#generations.get(generationKey(event.pid, event.generation));
      if (exact) return exact;
    }
    const active = this.#active.get(event.pid);
    if (active) return active;
    return this.#createImplicit(event.pid, event.generation ?? 1, event);
  }

  #nextOrdinal(pid) {
    const list = this.#byPid.get(pid) ?? [];
    return list.reduce((max, gen) => Math.max(max, gen.generation), 0) + 1;
  }

  #closeLanes(gen, event, reason, diagnosticCode) {
    for (const lane of gen.lanes.values()) {
      if (lane.stack.length === 0) continue;
      this.#diagnose(event, diagnosticCode, {
        pid: gen.pid, generation: gen.generation, lane: lane.id, count: lane.stack.length,
      }, gen);
      const laneEvent = { ...event, lane: lane.id };
      for (const call of lane.invalidate(laneEvent, reason)) this.#calls.push(call);
    }
  }

  #fork(event) {
    const childPid = event.pid;
    const parentPid = event.ppid;
    const childGeneration = event.generation ?? this.#nextOrdinal(childPid);
    const childKey = generationKey(childPid, childGeneration);
    requireEvidence(!this.#generations.has(childKey), 'LIFECYCLE_CONFLICT',
      'Fork reuses a process generation key already present in the capture',
      { key: childKey, seq: event.seq });
    requireEvidence(!this.#active.has(childPid), 'LIFECYCLE_CONFLICT',
      'Fork declares a child pid that is still alive', { pid: childPid, seq: event.seq });

    let parent = this.#active.get(parentPid) ?? null;
    if (event.parentGeneration) {
      const declared = this.#generations.get(generationKey(parentPid, event.parentGeneration));
      requireEvidence(declared, 'LIFECYCLE_PARENT',
        'Fork references a parent generation absent from the capture',
        { ppid: parentPid, parentGeneration: event.parentGeneration, seq: event.seq });
      requireEvidence(declared === this.#active.get(parentPid), 'LIFECYCLE_PARENT',
        'Fork parent generation was already replaced or exited at fork time',
        { ppid: parentPid, parentGeneration: event.parentGeneration, seq: event.seq });
      parent = declared;
    } else if (!parent) {
      parent = this.#createImplicit(parentPid, 1, event);
    }

    const child = new Generation({
      pid: childPid,
      generation: childGeneration,
      origin: 'fork',
      ppid: parent.pid,
      parentGeneration: parent.generation,
      artifacts: this.#artifacts,
      born: { seq: event.seq, time: event.time },
      start: { seq: event.seq, time: event.time },
    });
    this.#pushGeneration(child);
    this.#active.set(childPid, child);
    child.scope.inheritFrom(parent.scope, parent);
    return child;
  }

  #replace(event) {
    const pid = event.pid;
    const current = this.#active.get(pid);
    requireEvidence(current, 'LIFECYCLE_ORDER',
      'Image replacement for a pid without a live process generation', { pid, seq: event.seq });
    const nextGeneration = event.generation ?? current.generation + 1;
    requireEvidence(nextGeneration > current.generation, 'LIFECYCLE_GENERATION',
      'Replacement generation must advance the process generation ordinal',
      { pid, current: current.generation, next: nextGeneration, seq: event.seq });
    requireEvidence(!this.#generations.has(generationKey(pid, nextGeneration)), 'LIFECYCLE_CONFLICT',
      'Replacement reuses an existing process generation key',
      { key: generationKey(pid, nextGeneration), seq: event.seq });

    const closeEvent = { ...event, lane: 0 };
    current.endSeq = event.seq;
    current.endNs = event.time;
    current.endReason = { outcome: 'replaced' };
    this.#closeLanes(current, closeEvent, 'image-replaced', 'image-replaced');
    this.#active.delete(pid);

    const next = new Generation({
      pid,
      generation: nextGeneration,
      origin: 'exec',
      ppid: current.ppid,
      parentGeneration: current.parentGeneration,
      artifacts: this.#artifacts,
      born: { seq: event.seq, time: event.time },
      start: { seq: event.seq, time: event.time },
    });
    this.#pushGeneration(next);
    this.#active.set(pid, next);
    return next;
  }

  #exitProcess(event) {
    const pid = event.pid;
    let gen;
    if (event.generation !== undefined) {
      gen = this.#generations.get(generationKey(pid, event.generation)) ?? null;
      if (!gen) {
        // The exit frame itself is the first evidence for this generation
        // (for example when its mapping records were lost): record the end
        // reason rather than discarding the lifecycle evidence.
        gen = this.#createImplicit(pid, event.generation, event);
      }
      requireEvidence(this.#active.get(pid) === gen, 'LIFECYCLE_ORDER',
        'Process exit references a generation that already ended',
        { pid, generation: event.generation, seq: event.seq });
    } else {
      gen = this.#active.get(pid);
      if (!gen) gen = this.#createImplicit(pid, 1, event);
    }
    const signal = event.signal ?? 0;
    gen.endSeq = event.seq;
    gen.endNs = event.time;
    gen.endReason = {
      outcome: signal > 0 ? 'signal' : 'exit',
      exitCode: event.exitCode ?? 0,
      signal,
    };
    this.#closeLanes(gen, { ...event, lane: 0 }, 'process-exited', 'exit-with-open-call');
    if (this.#active.get(pid) === gen) this.#active.delete(pid);
    return gen;
  }

  #map(event) {
    const gen = this.#genForDataEvent(event);
    gen.lastSeq = event.seq;
    requireEvidence(this.#mappingEntries.length < MAX_MAPPING_ROWS, 'MAP_LIMIT', 'Excess mapping records in capture',
      { seq: event.seq });
    const record = gen.scope.applyLoad(event);
    this.#mappingEntries.push({ pid: gen.pid, generation: gen.generation, record });
    for (const range of record.ranges) {
      this.#knownRanges.push({
        pid: gen.pid, generation: gen.generation, instance: record.instance,
        digest: record.digest, start: range.start, end: range.end,
      });
    }
  }

  #unmap(event) {
    const gen = this.#genForDataEvent(event);
    gen.lastSeq = event.seq;
    gen.scope.applyUnload(event);
    for (const lane of gen.lanes.values()) {
      if (!lane.stack.some(frame => frame.resolution.instance === event.instance)) continue;
      const laneEvent = { ...event, lane: lane.id };
      this.#diagnose(laneEvent, 'unload-with-open-call', { instance: event.instance }, gen);
      this.#closeLanesForLane(gen, lane, laneEvent, 'unloaded-during-call');
    }
  }

  #closeLanesForLane(gen, lane, event, reason) {
    for (const call of lane.invalidate(event, reason)) this.#calls.push(call);
  }

  #addressHints(pc, currentKey) {
    const hints = [];
    for (const range of this.#knownRanges) {
      if (range.start > pc || pc >= range.end) continue;
      if (generationKey(range.pid, range.generation) === currentKey) continue;
      hints.push({
        pid: range.pid, generation: range.generation, instance: range.instance,
        artifact: range.digest,
        start: addressText(range.start), end: addressText(range.end),
      });
      if (hints.length >= MAX_ADDRESS_HINTS) break;
    }
    return hints;
  }

  #enter(gen, lane, event) {
    if (lane.openIds.has(event.call)) {
      this.#diagnose(event, 'duplicate-open-call', { call: event.call }, gen);
      this.#closeLanesForLane(gen, lane, event, 'broken-stack');
    }
    requireEvidence(
      lane.stack.length < MAX_DEPTH, 'CALL_DEPTH', 'Excess open call depth',
      { seq: event.seq, lane: event.lane, pid: gen.pid, generation: gen.generation },
    );
    let resolution = gen.scope.resolve(event.pc);
    if (resolution === null) {
      if (gen.origin === 'fork' || gen.ppid !== null) {
        resolution = {
          status: 'inherited-unproven',
          pid: gen.pid,
          generation: gen.generation,
          pc: addressText(event.pc),
          provenance: 'inherited-unproven',
          hints: this.#addressHints(event.pc, gen.key),
        };
      } else {
        resolution = { status: 'unmapped' };
      }
      this.#diagnose(event, resolution.status, {
        pc: addressText(event.pc),
        ...(resolution.status === 'inherited-unproven' && resolution.hints.length
          ? { sameAddressEvidence: resolution.hints.length } : {}),
      }, gen);
    } else if (resolution.status !== 'resolved') {
      this.#diagnose(event, resolution.status, { pc: addressText(event.pc) }, gen);
    }
    lane.begin(event, resolution, addressText);
  }

  #exit(gen, lane, event) {
    const current = lane.stack.at(-1);
    if (!current) {
      this.#diagnose(event, 'orphan-exit', { call: event.call }, gen);
      return;
    }
    if (current.call !== event.call) {
      this.#diagnose(event, 'mismatched-exit', { call: event.call, expected: current.call }, gen);
      this.#closeLanesForLane(gen, lane, event, 'broken-stack');
      return;
    }
    this.#calls.push(lane.close(event));
  }

  #loss(gen, lane, event) {
    lane.lostFrames += event.dropped;
    this.#diagnose(event, 'reported-loss', { dropped: event.dropped }, gen);
    this.#closeLanesForLane(gen, lane, event, 'capture-loss');
  }

  accept(rawEvent) {
    const canonical = resolveWireKind(rawEvent);
    const withKind = canonical === rawEvent.kind ? rawEvent : { ...rawEvent, kind: canonical };
    const event = normalizeProcessEvent(withKind);
    switch (event.kind) {
      case 'fork':
        this.#fork(event);
        return;
      case 'replace':
        this.#replace(event);
        return;
      case 'process-exit':
        this.#exitProcess(event);
        return;
      case 'map':
        this.#map(event);
        return;
      case 'unmap':
        this.#unmap(event);
        return;
      case 'enter': {
        const gen = this.#genForDataEvent(event);
        gen.lastSeq = event.seq;
        this.#enter(gen, gen.lane(event.lane), event);
        return;
      }
      case 'exit': {
        const gen = this.#genForDataEvent(event);
        gen.lastSeq = event.seq;
        this.#exit(gen, gen.lane(event.lane), event);
        return;
      }
      case 'loss': {
        const gen = this.#genForDataEvent(event);
        gen.lastSeq = event.seq;
        this.#loss(gen, gen.lane(event.lane), event);
        return;
      }
      default:
        throw new Error('ProcessReplay received an unknown event kind: ' + event.kind);
    }
  }

  #serializeMapping(entry) {
    const { record, pid, generation } = entry;
    return {
      pid,
      generation,
      instance: record.instance,
      digest: record.digest,
      component: record.component,
      artifactSize: record.artifactSize,
      bias: addressText(record.bias),
      loadSeq: record.loadSeq,
      loadNs: record.loadNs.toString(),
      unloadSeq: record.unloadSeq,
      unloadNs: record.unloadNs?.toString() ?? null,
      provenance: 'direct',
      ranges: record.ranges.map(range => ({ start: addressText(range.start), end: addressText(range.end) })),
    };
  }

  #processRow(gen, callStats) {
    const stats = callStats.get(gen.key) ?? { calls: 0, complete: 0, incomplete: 0 };
    let state = 'open';
    if (gen.endReason) state = gen.endReason.outcome === 'replaced' ? 'replaced' : 'exited';
    return {
      pid: gen.pid,
      generation: gen.generation,
      key: gen.key,
      ppid: gen.ppid,
      parentGeneration: gen.parentGeneration,
      origin: gen.origin,
      birthSeq: gen.born?.seq ?? null,
      birthNs: gen.born?.time?.toString() ?? null,
      startSeq: gen.start?.seq ?? gen.born?.seq ?? null,
      startNs: gen.start?.time?.toString() ?? null,
      endSeq: gen.endSeq,
      endNs: gen.endNs?.toString() ?? null,
      state,
      endReason: gen.endReason ? { ...gen.endReason } : null,
      directMappingCount: gen.scope.records.size,
      inheritedMappingCount: gen.scope.inherited.size,
      inherited: gen.scope.inheritedRecords(),
      laneCount: gen.lanes.size,
      callCount: stats.calls,
      complete: stats.complete,
      incomplete: stats.incomplete,
    };
  }

  finish(evidence) {
    const sealEvent = { seq: evidence.events + 1, time: evidence.lastNs, lane: 0 };
    for (const gen of this.#generations.values()) {
      for (const lane of gen.lanes.values()) {
        if (lane.stack.length === 0) continue;
        this.#diagnose(
          { ...sealEvent, lane: lane.id }, 'open-at-seal',
          { count: lane.stack.length }, gen,
        );
        for (const call of lane.invalidate({ ...sealEvent, lane: lane.id }, 'open-at-seal')) {
          this.#calls.push(call);
        }
      }
    }

    const callStats = new Map();
    for (const call of this.#calls) {
      if (call.pid === undefined) continue;
      const key = generationKey(call.pid, call.generation);
      const stats = callStats.get(key) ?? { calls: 0, complete: 0, incomplete: 0 };
      stats.calls += 1;
      stats[call.status === 'complete' ? 'complete' : 'incomplete'] += 1;
      callStats.set(key, stats);
    }

    const processes = [...this.#generations.values()]
      .sort((a, b) => a.born?.seq - b.born?.seq || a.pid - b.pid || a.generation - b.generation)
      .map(gen => this.#processRow(gen, callStats));

    const lanes = [];
    for (const gen of this.#generations.values()) {
      for (const lane of gen.lanes.values()) {
        lanes.push({
          pid: gen.pid,
          generation: gen.generation,
          lane: lane.id,
          lossEpochs: lane.epoch,
          dropped: lane.lostFrames,
        });
      }
    }
    lanes.sort((a, b) => a.pid - b.pid || a.generation - b.generation || a.lane - b.lane);

    return {
      evidence: { ...evidence, lastNs: evidence.lastNs.toString() },
      mode: 'process',
      mappings: this.#mappingEntries.map(entry => this.#serializeMapping(entry)),
      calls: this.#calls.sort((left, right) => left.entrySeq - right.entrySeq),
      diagnostics: this.#diagnostics,
      lanes,
      processes,
    };
  }
}
