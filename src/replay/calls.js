import { requireEvidence } from '../errors.js';
import { resolveWireKind } from '../capture/wire.js';
import { MapTimeline, addressText } from './mappings.js';
import { Lane } from './lane.js';
import { ProcessReplay } from './process.js';

const MAX_LANES = 2048;
const MAX_DEPTH = 512;

const PROCESS_KINDS = new Set([
  'fork', 'process-fork', 'spawn', 'birth',
  'replace', 'process-replace', 'exec', 'exec-replace', 'image-replace', 'execve',
  'process-exit', 'proc-exit', 'process-end', 'exit-process', 'process-exited', 'terminate',
]);

class LegacyReplay {
  #lanes = new Map();
  #diagnostics = [];
  #calls = [];

  constructor(artifacts) {
    this.maps = new MapTimeline(artifacts);
  }

  #lane(id) {
    let lane = this.#lanes.get(id);
    if (!lane) {
      requireEvidence(this.#lanes.size < MAX_LANES, 'LANE_LIMIT', 'Excess capture lanes', { lane: id });
      lane = new Lane(id);
      this.#lanes.set(id, lane);
    }
    return lane;
  }

  #diagnose(event, code, details = {}) {
    this.#diagnostics.push({ code, seq: event.seq, lane: event.lane, ...details });
  }

  #interrupt(lane, event, reason) {
    for (const call of lane.invalidate(event, reason)) this.#calls.push(call);
  }

  #enter(lane, event) {
    if (lane.openIds.has(event.call)) {
      this.#diagnose(event, 'duplicate-open-call', { call: event.call });
      this.#interrupt(lane, event, 'broken-stack');
    }
    requireEvidence(
      lane.stack.length < MAX_DEPTH, 'CALL_DEPTH', 'Excess open call depth',
      { seq: event.seq, lane: event.lane },
    );
    const resolution = this.maps.resolve(event.pc);
    if (resolution.status !== 'resolved') {
      this.#diagnose(event, resolution.status, { pc: addressText(event.pc) });
    }
    lane.begin(event, resolution, addressText);
  }

  #exit(lane, event) {
    const current = lane.stack.at(-1);
    if (!current) {
      this.#diagnose(event, 'orphan-exit', { call: event.call });
      return;
    }
    if (current.call !== event.call) {
      this.#diagnose(event, 'mismatched-exit', { call: event.call, expected: current.call });
      this.#interrupt(lane, event, 'broken-stack');
      return;
    }
    this.#calls.push(lane.close(event));
  }

  #loss(lane, event) {
    lane.lostFrames += event.dropped;
    this.#diagnose(event, 'reported-loss', { dropped: event.dropped });
    this.#interrupt(lane, event, 'capture-loss');
  }

  #unmap(event) {
    this.maps.applyUnload(event);
    for (const lane of this.#lanes.values()) {
      if (!lane.stack.some(frame => frame.resolution.instance === event.instance)) continue;
      const laneEvent = { ...event, lane: lane.id };
      this.#diagnose(laneEvent, 'unload-with-open-call', { instance: event.instance });
      this.#interrupt(lane, laneEvent, 'unloaded-during-call');
    }
  }

  accept(event) {
    if (event.kind === 'map') {
      this.maps.applyLoad(event);
      return;
    }
    if (event.kind === 'unmap') {
      this.#unmap(event);
      return;
    }
    const lane = this.#lane(event.lane);
    switch (event.kind) {
      case 'enter':
        this.#enter(lane, event);
        break;
      case 'exit':
        this.#exit(lane, event);
        break;
      case 'loss':
        this.#loss(lane, event);
        break;
      default:
        throw new Error('Replay received an unknown event kind');
    }
  }

  finish(evidence) {
    for (const lane of this.#lanes.values()) {
      if (lane.stack.length === 0) continue;
      const event = { seq: evidence.events + 1, time: evidence.lastNs, lane: lane.id };
      this.#diagnose(event, 'open-at-seal', { count: lane.stack.length });
      this.#interrupt(lane, event, 'open-at-seal');
    }
    return {
      evidence: { ...evidence, lastNs: evidence.lastNs.toString() },
      mappings: this.maps.records(),
      calls: this.#calls.sort((left, right) => left.entrySeq - right.entrySeq),
      diagnostics: this.#diagnostics,
      lanes: [...this.#lanes.values()].sort((a, b) => a.id - b.id).map(lane => ({
        lane: lane.id,
        lossEpochs: lane.epoch,
        dropped: lane.lostFrames,
      })),
    };
  }
}

export class Replay {
  #artifacts;
  #inner = null;

  constructor(artifacts) {
    this.#artifacts = artifacts;
  }

  #route(event) {
    if (this.#inner) return this.#inner;
    const processAware = event.pid !== undefined
      || PROCESS_KINDS.has(event.kind)
      || (typeof event.kind === 'string' && event.kind.startsWith('process-'));
    this.#inner = processAware
      ? new ProcessReplay(this.#artifacts)
      : new LegacyReplay(this.#artifacts);
    return this.#inner;
  }

  accept(rawEvent) {
    const wireKind = resolveWireKind(rawEvent);
    const event = wireKind === rawEvent.kind ? rawEvent : { ...rawEvent, kind: wireKind };
    this.#route(event).accept(event);
  }

  finish(evidence) {
    if (!this.#inner) this.#inner = new LegacyReplay(this.#artifacts);
    return this.#inner.finish(evidence);
  }
}

export { LegacyReplay };
