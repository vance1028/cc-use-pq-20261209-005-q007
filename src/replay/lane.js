function callResult(frame, endSeq, end, inclusive, status) {
  return {
    call: frame.call,
    lane: frame.lane,
    epoch: frame.epoch,
    entrySeq: frame.entrySeq,
    parentSeq: frame.parentSeq,
    endSeq,
    pc: frame.pc,
    resolution: frame.resolution,
    startNs: frame.start.toString(),
    endNs: end.toString(),
    status,
    inclusiveNs: inclusive?.toString() ?? null,
    exclusiveNs: inclusive === null ? null : (inclusive - frame.childrenNs).toString(),
    ...(frame.context ? { pid: frame.context.pid, generation: frame.context.generation } : {}),
  };
}

export class Lane {
  constructor(id, context = null) {
    this.id = id;
    this.context = context;
    this.stack = [];
    this.openIds = new Set();
    this.lostFrames = 0;
    this.epoch = 0;
  }

  begin(event, resolution, addressText) {
    const parent = this.stack.at(-1);
    const frame = {
      call: event.call,
      lane: event.lane,
      epoch: this.epoch,
      entrySeq: event.seq,
      start: event.time,
      parentSeq: parent?.entrySeq ?? null,
      pc: addressText(event.pc),
      resolution,
      childrenNs: 0n,
      context: this.context,
    };
    this.stack.push(frame);
    this.openIds.add(event.call);
  }

  close(event) {
    const finished = this.stack.pop();
    this.openIds.delete(finished.call);
    const inclusive = event.time - finished.start;
    const parent = this.stack.at(-1);
    if (parent) parent.childrenNs += inclusive;
    return callResult(finished, event.seq, event.time, inclusive, 'complete');
  }

  invalidate(event, reason) {
    const incomplete = this.stack.map(frame =>
      callResult(frame, event.seq, event.time, null, reason),
    );
    this.stack.length = 0;
    this.openIds.clear();
    this.epoch += 1;
    return incomplete;
  }
}
