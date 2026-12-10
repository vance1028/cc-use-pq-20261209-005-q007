import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { messageFor, requireEvidence } from './errors.js';
import { compare, ingest } from './lab.js';
import { audit } from './report/audit.js';
import { Archive } from './report/archive.js';
import { pageOf, summaryOf } from './report/query.js';
import { compareScopesFromOptions, scopeFromOptions } from './report/scope.js';

const HELP = [
  'Lensline archives and compares local ELF capture evidence.',
  '  ingest --store DIR --capture FILE --catalog FILE --workload NAME',
  '  list --store DIR',
  '  show --store DIR --session ID [--process PID[:GEN]] [--pid PID] [--generation GEN]',
  '  read --store DIR --session ID --view calls|mappings|diagnostics|processes',
  '         [--lane N] [--process PID[:GEN]] [--pid PID] [--generation GEN] [--after SEQ] [--limit N]',
  '  processes --store DIR --session ID [--process PID[:GEN]] [--pid PID] [--generation GEN] [--after SEQ] [--limit N]',
  '  verify --store DIR --session ID [--expect SHA256] [--capture FILE --catalog FILE]',
  '  compare --store DIR --baseline ID --candidate ID',
  '         [--baseline-process PID[:GEN]] [--candidate-process PID[:GEN]]',
  '         [--baseline-pid PID] [--baseline-generation GEN]',
  '         [--candidate-pid PID] [--candidate-generation GEN]',
].join('\n');

const REQUIRED = {
  ingest: ['store', 'capture', 'catalog', 'workload'],
  list: ['store'],
  show: ['store', 'session'],
  read: ['store', 'session', 'view'],
  processes: ['store', 'session'],
  generations: ['store', 'session'],
  verify: ['store', 'session'],
  compare: ['store', 'baseline', 'candidate'],
};

const PROCESS_QUERY_OPTIONS = ['process', 'pid', 'generation', 'gen', 'after', 'limit'];

const OPTIONAL = {
  ingest: [],
  list: [],
  show: ['process', 'pid', 'generation', 'gen'],
  read: ['lane', 'after', 'limit', 'process', 'pid', 'generation', 'gen'],
  processes: PROCESS_QUERY_OPTIONS,
  generations: PROCESS_QUERY_OPTIONS,
  verify: ['expect', 'capture', 'catalog'],
  compare: [
    'baseline-process', 'candidate-process',
    'baseline-pid', 'baseline-generation', 'baseline-gen',
    'candidate-pid', 'candidate-generation', 'candidate-gen',
  ],
};

function argsFor(command, args) {
  requireEvidence(Object.hasOwn(REQUIRED, command), 'ARGUMENTS', 'Unknown command');
  const allowed = [...REQUIRED[command], ...(OPTIONAL[command] ?? [])];
  const options = Object.fromEntries(allowed.map(key => [key, { type: 'string' }]));
  let parsed;
  try {
    parsed = parseArgs({ args, options, strict: true, tokens: true });
  } catch (error) {
    requireEvidence(false, 'ARGUMENTS', error.message);
  }
  const seen = new Set();
  for (const token of parsed.tokens) {
    requireEvidence(!seen.has(token.name), 'ARGUMENTS', 'Repeated option --' + token.name);
    seen.add(token.name);
  }
  for (const key of REQUIRED[command]) {
    requireEvidence(parsed.values[key], 'ARGUMENTS', 'Required option --' + key);
  }
  return parsed.values;
}

function optionalInteger(options, key) {
  if (!Object.hasOwn(options, key)) return undefined;
  requireEvidence(/^(0|[1-9][0-9]*)$/u.test(options[key]), 'ARGUMENTS', 'Expected an integer for --' + key);
  return Number(options[key]);
}

export async function run(args) {
  const [command, ...rest] = args;
  if (command === undefined || command === '--help') return HELP;
  const options = argsFor(command, rest);
  const archive = new Archive(options.store);
  switch (command) {
    case 'ingest':
      return ingest(archive, options);
    case 'list':
      return { sessions: await archive.list() };
    case 'show': {
      const item = await archive.read(options.session);
      return summaryOf(item, scopeFromOptions(options));
    }
    case 'read': {
      const item = await archive.read(options.session);
      return pageOf(item, options.view, {
        lane: optionalInteger(options, 'lane'),
        after: optionalInteger(options, 'after'),
        limit: optionalInteger(options, 'limit'),
        scope: scopeFromOptions(options),
      });
    }
    case 'processes':
    case 'generations': {
      const item = await archive.read(options.session);
      return pageOf(item, 'processes', {
        after: optionalInteger(options, 'after'),
        limit: optionalInteger(options, 'limit'),
        scope: scopeFromOptions(options),
      });
    }
    case 'verify':
      return audit(archive, options.session, options);
    case 'compare':
      return compare(archive, options.baseline, options.candidate, compareScopesFromOptions(options));
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const result = await run(process.argv.slice(2));
    process.stdout.write((typeof result === 'string' ? result : JSON.stringify(result)) + '\n');
  } catch (error) {
    process.stderr.write(JSON.stringify(messageFor(error)) + '\n');
    process.exitCode = 1;
  }
}
