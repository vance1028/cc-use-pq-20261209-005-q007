// Compatibility entry point for the process-generation engine. The canonical
// implementation lives in ./process.js; this module exposes the same engine
// under the conventional timeline/session names used by tooling.
export { ProcessReplay, GenerationScope, generationKey, normalizeProcessEvent } from './process.js';
export { ProcessReplay as ProcessTimeline } from './process.js';
export { ProcessReplay as ProcessSession } from './process.js';
