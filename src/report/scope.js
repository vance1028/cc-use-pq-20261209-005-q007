import { requireEvidence } from '../errors.js';
import { MAX_PID } from '../capture/wire.js';
import { buildMetrics } from './metrics.js';

const SELECTOR = /^(\d+)(?::(\d+))?$/u;

export function parseProcessSelector(value, option = '--process') {
  if (value === undefined || value === null || value === '') return null;
  const match = SELECTOR.exec(String(value));
  requireEvidence(match, 'ARGUMENTS', 'Expected a PID or PID:generation process selector', { option, value });
  const pid = Number(match[1]);
  const generation = match[2] === undefined ? undefined : Number(match[2]);
  requireEvidence(
    Number.isSafeInteger(pid) && pid >= 1 && pid <= MAX_PID,
    'ARGUMENTS', 'Process identifier is out of range', { option, value },
  );
  if (generation !== undefined) {
    requireEvidence(
      Number.isSafeInteger(generation) && generation >= 1 && generation <= MAX_PID,
      'ARGUMENTS', 'Process generation is out of range', { option, value },
    );
  }
  return generation === undefined ? { pid } : { pid, generation };
}

function parseBareId(value, label) {
  if (value === undefined) return undefined;
  requireEvidence(/^(0|[1-9][0-9]*)$/u.test(String(value)), 'ARGUMENTS', 'Expected an integer for ' + label);
  const number = Number(value);
  requireEvidence(number >= 1 && number <= MAX_PID, 'ARGUMENTS', label + ' is out of range');
  return number;
}

/**
 * Build a loose row filter from CLI options. The filter may name only a pid
 * (every generation of a reused pid) or an exact pid+generation.
 */
export function scopeFromOptions(options = {}) {
  const selector = parseProcessSelector(options.process, '--process');
  const pid = parseBareId(options.pid, '--pid');
  const generation = parseBareId(options.generation ?? options.gen, '--generation');
  if (selector) {
    if (pid !== undefined) {
      requireEvidence(pid === selector.pid, 'ARGUMENTS', 'Conflicting --process and --pid selectors');
    }
    if (generation !== undefined && selector.generation !== undefined) {
      requireEvidence(generation === selector.generation, 'ARGUMENTS', 'Conflicting process generation selectors');
    }
    return {
      pid: selector.pid,
      generation: selector.generation ?? generation,
    };
  }
  if (pid === undefined && generation === undefined) return null;
  return { pid, generation };
}

export function compareScopesFromOptions(options = {}) {
  const baseline = parseProcessSelector(options['baseline-process'], '--baseline-process')
    ?? combineBare(options, 'baseline');
  const candidate = parseProcessSelector(options['candidate-process'], '--candidate-process')
    ?? combineBare(options, 'candidate');
  return { baseline, candidate };
}

function combineBare(options, side) {
  const pid = parseBareId(options[side + '-pid'], '--' + side + '-pid');
  const generation = parseBareId(
    options[side + '-generation'] ?? options[side + '-gen'],
    '--' + side + '-generation',
  );
  if (pid === undefined && generation === undefined) return null;
  return { pid, generation };
}

export function rowInScope(row, scope) {
  if (!scope) return true;
  if (scope.pid !== undefined && row.pid !== scope.pid) return false;
  if (scope.generation !== undefined && row.generation !== scope.generation) return false;
  return true;
}

/**
 * Project a sealed session report onto exactly one process generation.
 * The archived full report stays untouched; counts, coverage and metrics are
 * recomputed from the filtered evidence so conclusions stay inside the scope.
 */
export function selectScope(report, scope) {
  if (!scope) return report;
  const processes = Array.isArray(report.processes) ? report.processes : [];
  const hasProcessEvidence = processes.length > 0
    || (Array.isArray(report.calls) && report.calls.some(call => call.pid !== undefined));
  requireEvidence(
    hasProcessEvidence,
    'SCOPE_UNAVAILABLE',
    'This capture records a single process without process-generation evidence; query the whole session instead',
  );

  let matches = processes.filter(row => rowInScope(row, scope));
  if (scope.pid === undefined && scope.generation !== undefined) {
    matches = processes.filter(row => row.generation === scope.generation);
  }
  requireEvidence(
    matches.length > 0,
    'SCOPE_NOT_FOUND',
    'No process generation matches the requested scope',
    { scope, generations: processes.map(row => row.key) },
  );
  requireEvidence(
    matches.length === 1,
    'SCOPE_AMBIGUOUS',
    'Selector matches several process generations; name PID:generation explicitly',
    { scope, matches: matches.map(row => row.key) },
  );
  const target = matches[0];
  const inTarget = row => row.pid === target.pid && row.generation === target.generation;
  const scoped = {
    ...report,
    calls: (report.calls ?? []).filter(inTarget),
    diagnostics: (report.diagnostics ?? []).filter(inTarget),
    mappings: (report.mappings ?? []).filter(inTarget),
    lanes: (report.lanes ?? []).filter(inTarget),
    processes: [target],
  };
  return {
    ...scoped,
    ...buildMetrics(scoped),
    scope: { pid: target.pid, generation: target.generation, key: target.key },
  };
}
