import { requireEvidence } from '../errors.js';
import { rowInScope, selectScope } from './scope.js';

export function summaryOf(item, scope = null) {
  const report = scope ? selectScope(item.report, scope) : item.report;
  const { workload, evidence, counts, coverage, lanes, mappings, metrics, processes } = report;
  return {
    digest: item.digest,
    ...(report.scope ? { scope: report.scope } : {}),
    workload,
    evidence,
    counts,
    coverage,
    lanes,
    mappingCount: mappings.length,
    metrics,
    processes: processes ?? [],
  };
}

function pageStart(rows, after, getSeq) {
  let left = 0;
  let right = rows.length;
  while (left < right) {
    const middle = Math.floor((left + right) / 2);
    if (getSeq(rows[middle]) <= after) left = middle + 1;
    else right = middle;
  }
  return left;
}

const VIEWS = ['calls', 'mappings', 'diagnostics', 'processes'];
const VIEW_ALIASES = new Map([
  ['process', 'processes'],
  ['processes', 'processes'],
  ['lifecycle', 'processes'],
  ['generations', 'processes'],
  ['generation', 'processes'],
]);

export function normalizeView(view) {
  return VIEW_ALIASES.get(view) ?? view;
}

export function pageOf({ report, digest }, rawView, { lane, after = 0, limit = 50, scope = null } = {}) {
  const view = normalizeView(rawView);
  requireEvidence(
    Number.isSafeInteger(after) && after >= 0 && Number.isSafeInteger(limit) && limit >= 1 && limit <= 500,
    'QUERY', 'Invalid page cursor or result limit',
  );
  requireEvidence(
    lane === undefined || (Number.isInteger(lane) && lane >= 1 && lane <= 0xffff),
    'QUERY', 'Invalid lane filter',
  );
  requireEvidence(
    VIEWS.includes(view)
      && (view !== 'mappings' && view !== 'processes' || lane === undefined),
    'QUERY', 'Invalid archive view or lane filter',
  );
  const getSeq = view === 'calls' ? row => row.entrySeq
    : view === 'mappings' ? row => row.loadSeq
      : view === 'processes' ? row => (row.startSeq ?? row.birthSeq ?? 0)
        : row => row.seq;
  const source = (report[view] ?? []).filter(row => rowInScope(row, scope));
  const result = [];
  let nextAfter = null;
  for (let i = pageStart(source, after, getSeq); i < source.length; i += 1) {
    const row = source[i];
    if (lane !== undefined && row.lane !== lane) continue;
    if (result.length >= limit && getSeq(row) !== getSeq(result.at(-1))) {
      nextAfter = getSeq(result.at(-1));
      break;
    }
    result.push(row);
  }
  return {
    session: report.evidence.session,
    digest,
    view,
    ...(scope ? { scope } : {}),
    ...(lane === undefined ? {} : { lane }),
    nextAfter,
    items: result,
  };
}
