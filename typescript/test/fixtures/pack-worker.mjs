// A pack worker on a thread of its own: the stand-in glue of wasm-glue.mjs, served as a page's worker serves a bundle.
import { parentPort, workerData } from 'node:worker_threads';
import { servePackWorker } from '../../dist/browser/index.js';
import { makeGlue } from './wasm-glue.mjs';

servePackWorker(parentPort, { bindings: makeGlue(workerData.pack, workerData.how ?? {}), allowDevKeys: workerData.allowDevKeys === true });
