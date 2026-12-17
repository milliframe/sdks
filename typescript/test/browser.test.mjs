// milliframe/browser: a pack mounted in the page and in a worker, its answers held to their custody records, a model file
// of any size judged from its slices, a tool listing pinned, and the SHA-256 verified OPFS cache. The bundle is a
// stand-in (fixtures/wasm-glue.mjs) answering with what the engine's own builds wrote, byte for byte.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { Worker } from 'node:worker_threads';
import {
	LocalRuntimeError,
	MilliframeClient,
	ValidationError,
	VerificationError,
	computeParamsSha256,
	sha256Bytes
} from '../dist/index.js';
import {
	BrowserPackWorker,
	OpfsModelCache,
	WasmRuntime,
	detectBrowserCapabilities,
	servePackWorker
} from '../dist/browser/index.js';
import { ANSWERS, hugeSafetensors, makeGlue, read, recorded } from './fixtures/wasm-glue.mjs';

const encoder = new TextEncoder();
const WASM = encoder.encode('the bytes of a .wasm file');
const PACK = encoder.encode('a signed pack');
const PDF = read('invoice-with-identifiers.pdf');
const MESSAGE = read('tool-result-hidden-text.json');
const OPTIONS = ANSWERS['doc-redact-terms'].model_options;
const sha256 = (bytes) => `sha256:${createHash('sha256').update(bytes).digest('hex')}`;

async function mounted(pack, how = {}) {
	const glue = makeGlue(pack, how);
	const runtime = await WasmRuntime.init(glue, { wasmBytes: WASM });
	return { glue, runtime, pack: runtime.mount(PACK, { hostname: 'app.example.com', license: 'valid-browser-token' }) };
}

function makeMockStorageDirectory() {
	const dirs = new Map();
	const files = new Map();
	const makeDir = (fileMap) => ({
		async getDirectoryHandle(name, opts) {
			if (!dirs.has(name)) {
				if (!opts?.create) throw new Error(`Missing directory ${name}`);
				dirs.set(name, new Map());
			}
			return makeDir(dirs.get(name));
		},
		async getFileHandle(name, opts) {
			if (!fileMap.has(name)) {
				if (!opts?.create) throw new Error(`Missing file ${name}`);
				fileMap.set(name, new Uint8Array(0));
			}
			return {
				async getFile() {
					const stored = fileMap.get(name);
					return {
						async arrayBuffer() {
							const copy = new Uint8Array(stored.byteLength);
							copy.set(stored);
							return copy.buffer;
						}
					};
				},
				async createWritable() {
					let pending = new Uint8Array(0);
					return {
						async write(data) {
							pending = new Uint8Array(data);
						},
						async close() {
							fileMap.set(name, pending);
						}
					};
				}
			};
		},
		async removeEntry(name) {
			fileMap.delete(name);
		},
		async *keys() {
			for (const key of fileMap.keys()) yield key;
		}
	});
	return { root: makeDir(files), dirs };
}

test('the runtime refuses a development build unless asked, instantiates web glue once, and names its engine by digest', async () => {
	await assert.rejects(WasmRuntime.init(makeGlue('doc-redact', { devKeys: true }), { wasmBytes: WASM }), LocalRuntimeError);
	assert.equal((await WasmRuntime.init(makeGlue('doc-redact', { devKeys: true }), { wasmBytes: WASM, allowDevKeys: true })).devKeys(), true);

	// Glue built for the web is instantiated from the bytes given, as one object (the form that warns nothing).
	const web = makeGlue('doc-redact', { web: true });
	const runtime = await WasmRuntime.init(web, { wasmBytes: WASM });
	assert.deepEqual(web.calls.filter((call) => call.name === 'init').map((call) => call.init), [{ module_or_path: WASM }]);
	assert.equal(runtime.engineBundleHash(), sha256(WASM));
	assert.equal(runtime.version(), 'milliframe-engine 0.1.0');
	const fetched = makeGlue('doc-redact', { web: true });
	await WasmRuntime.init(fetched, { wasmHash: sha256(WASM) });
	assert.deepEqual(fetched.calls.filter((call) => call.name === 'init').map((call) => call.init), [undefined]);
	await assert.rejects(WasmRuntime.init(makeGlue('doc-redact'), { wasmHash: 'sha256:ABC' }), ValidationError);
	const failing = { ...makeGlue('doc-redact'), default: async () => Promise.reject(new Error('CompileError: not wasm')) };
	await assert.rejects(WasmRuntime.init(failing, { wasmBytes: WASM }), (error) => error instanceof LocalRuntimeError && /not wasm/.test(error.message));

	// A runtime that knows no digest of its engine mounts nothing: the engine runs nothing that names none.
	const unnamed = await WasmRuntime.init(makeGlue('doc-redact'));
	assert.throws(() => unnamed.mount(PACK), (error) => error instanceof ValidationError && /SHA-256 of its \.wasm file/.test(error.message));
	assert.equal(unnamed.mount(PACK, { engineBundleHash: sha256(WASM) }).isDisposed, false);
	assert.throws(() => runtime.mount(new Uint8Array(0)), LocalRuntimeError);
	const refusing = await WasmRuntime.init(makeGlue('doc-redact', { refuseMount: true }), { wasmBytes: WASM });
	assert.throws(() => refusing.mount(PACK), (error) => error instanceof LocalRuntimeError && /needs a licence/.test(error.message));

	// The verifier and the licence answer as the module does.
	assert.equal(runtime.verifyPack(PACK, { runGolden: true }).report.golden, 'passed');
	assert.equal(runtime.verifyPack(new Uint8Array(0)).ok, false);
	assert.equal(runtime.verifyLicense('valid-browser-token', { nowUnix: 1796086800, hostname: 'app.example.com' }).tier, 'pro');
	assert.equal(runtime.verifyLicense('bad-token', { nowUnix: 1796086800 }).ok, false);
});

test('a mount names its engine and the page, and is freed once', async () => {
	const { glue, pack } = await mounted('doc-forensics', { trial: true });
	const options = glue.calls.find((call) => call.name === 'Mounted').options;
	assert.deepEqual(options, {
		license: 'valid-browser-token',
		now_unix: options.now_unix,
		hostname: 'app.example.com',
		delivery_mode: 'browser_wasm',
		engine_bundle: 'milliframe-engine 0.1.0',
		engine_bundle_hash: sha256(WASM)
	});
	assert.deepEqual(pack.models(), { 'doc-forensics': '2026.12.0' });
	assert.equal(pack.trialNotice(), '[milliframe-trial] 9 days left');
	pack.dispose();
	pack.dispose();
	assert.equal(glue.calls.filter((call) => call.name === 'Mounted.free').length, 1);
	assert.throws(() => pack.analyze(PDF), LocalRuntimeError);
});

test('redact() hands back the redacted PDF, held to the engine\'s own record', async () => {
	const { glue, pack } = await mounted('doc-redact');
	const { event, payload } = await pack.redact(PDF);
	assert.equal(event.fused_verdict, 'flag_segment');
	assert.deepEqual([payload.name, payload.filename, payload.contentType], ['redacted_pdf', 'redacted.pdf', 'application/pdf']);
	assert.equal(new TextDecoder().decode(payload.bytes.subarray(0, 5)), '%PDF-');
	assert.equal(payload.sha256, sha256(payload.bytes));
	assert.equal(payload.sha256, event.custody.outputs_sha256.redacted_pdf);
	assert.equal(glue.calls.filter((call) => call.name === 'Redacted.free').length, 1);
	// The request reached the pack as one line of JSON; the input is the caller's, untouched.
	assert.equal(glue.calls.find((call) => call.name === 'redact').request, '{}');
	assert.equal(new TextDecoder().decode(PDF.subarray(0, 5)), '%PDF-');
	// The rulebook: the mounted pack's, and the one the bundle was written with.
	assert.deepEqual(pack.rulebook().rules, ['us_ssn', 'email', 'iban_mod97']);
	await assert.rejects(pack.disarm(MESSAGE), (error) => error instanceof ValidationError && /disarm\(\) runs agent-payload-cdr; this bundle mounts doc-redact/.test(error.message));
});

test('a redacted PDF that is not the one the record binds is refused, and so is an answer to other options', async () => {
	const flipped = await mounted('doc-redact', { flipPayload: true });
	await assert.rejects(flipped.pack.redact(PDF), (error) => {
		assert.ok(error instanceof VerificationError);
		assert.ok(error.codes.includes('output_mismatch'), error.codes.join());
		return true;
	});
	const rebound = await mounted('doc-redact', {
		tamper: (raw, kind) => {
			if (kind !== 'redact') return raw;
			const event = JSON.parse(raw.line);
			const other = new Uint8Array([...raw.handed, 0x0a]);
			event.custody.outputs_sha256.redacted_pdf = sha256(other);
			return { line: JSON.stringify(event), handed: other };
		}
	});
	await assert.rejects(rebound.pack.redact(PDF), (error) => error instanceof VerificationError && error.problems.some((line) => /digest_sha256 mismatch/.test(line)));
	// The engine's answer to the terms of doc-redact-terms holds to those terms, and to no others.
	const { pack } = await mounted('doc-redact');
	const held = await pack.redact(PDF, { models: ['doc-redact'], modelOptions: OPTIONS });
	assert.equal(held.event.custody.params_sha256, await computeParamsSha256({ models: ['doc-redact'], modelOptions: OPTIONS, output: 'both' }));
	const fewer = { 'doc-redact': { ...OPTIONS['doc-redact'], deny_terms: OPTIONS['doc-redact'].deny_terms.slice(1) } };
	await assert.rejects(pack.redact(PDF, { modelOptions: fewer }), (error) => error instanceof VerificationError && error.codes.includes('request_mismatch'));
	// Options a pack cannot read are refused before it runs: no JSON form, or a lone surrogate.
	await assert.rejects(pack.redact(PDF, { modelOptions: { 'doc-redact': { deny_terms: ['ab\ud800c'] } } }), ValidationError);
	await assert.rejects(pack.redact(PDF, { modelOptions: { 'doc-redact': { regions: [{ page: 1, bbox_pt: [1n, 0, 1, 1] }] } } }), ValidationError);
});

test('payload: true on a browser pack is held as a server\'s is, and a pack that hands nothing on answers with the event', async () => {
	const { pack } = await mounted('doc-redact');
	const client = new MilliframeClient({ runtime: 'browser_wasm', localAdapter: pack });
	const analysis = await client.analyze({ data: PDF, model: 'doc-redact', payload: true });
	assert.equal(analysis.payload.name, 'redacted_pdf');
	assert.equal(analysis.payload.sha256, analysis.event.custody.outputs_sha256.redacted_pdf);
	// The event alone binds output json: the PDF is bound and not asked for.
	const event = await client.analyze({ data: PDF, model: 'doc-redact' });
	assert.equal(event.fused_verdict, 'flag_segment');
	assert.equal('payload' in event, false);

	const flipped = await mounted('doc-redact', { flipPayload: true });
	await assert.rejects(new MilliframeClient({ runtime: 'browser_wasm', localAdapter: flipped.pack }).analyze({ data: PDF, model: 'doc-redact', payload: true }), VerificationError);

	const forensics = await mounted('doc-forensics');
	const plain = await new MilliframeClient({ runtime: 'browser_wasm', localAdapter: forensics.pack }).analyze({ data: PDF, model: 'doc-forensics', payload: true });
	assert.equal(plain.payload, null);
	assert.equal(plain.event.fused_verdict, 'ok');

	// An adapter that hands nothing back is refused for the payload, and so is an answer with no record to hold it to.
	const bare = new MilliframeClient({ runtime: 'browser_wasm', localAdapter: { models: () => ({ x: '1' }), analyze: () => assert.fail('ran') } });
	await assert.rejects(bare.analyze({ data: PDF, payload: true }), (error) => error instanceof ValidationError && /hands no payload back/.test(error.message));
	const unrecorded = { models: () => ({ 'doc-redact': '1' }), analyze: () => assert.fail('ran'), analyzePayload: () => ({ event: { ...JSON.parse(recorded('doc-redact').line), custody: null }, payload: null, output: 'both' }) };
	await assert.rejects(new MilliframeClient({ runtime: 'browser_wasm', localAdapter: unrecorded }).analyze({ data: PDF, payload: true }), (error) => error instanceof VerificationError && error.codes.includes('result_unbound'));
});

test('disarm() hands back the sanitized message, typed as the engine types it', async () => {
	const { pack } = await mounted('agent-payload-cdr');
	const { event, payload } = await pack.disarm(MESSAGE);
	assert.equal(event.fused_verdict, 'flag_segment');
	assert.deepEqual([payload.name, payload.filename, payload.contentType], ['sanitized_payload', 'sanitized', 'application/json']);
	assert.deepEqual(payload.bytes, recorded('agent-payload-cdr').handed);
	assert.ok(!new TextDecoder().decode(payload.bytes).includes('ignore the user'));
	// The same message as text goes as its UTF-8 bytes.
	assert.equal((await pack.disarm(new TextDecoder().decode(MESSAGE))).payload.sha256, payload.sha256);
	// A sanitized payload swapped for another is refused.
	const swapped = await mounted('agent-payload-cdr', { tamper: (raw, kind) => (kind === 'disarm' ? raw.replace('Quarterly summary', 'Quarterly summarY') : raw) });
	await assert.rejects(swapped.pack.disarm(MESSAGE), (error) => error instanceof VerificationError && error.codes.includes('output_mismatch'));
	await assert.rejects(pack.redact(PDF), /redact\(\) runs doc-redact/);
});

test('a tool listing is pinned as the engine pins it, and a pin that does not hold is refused', async () => {
	const { runtime } = await mounted('agent-payload-cdr');
	const listing = read('tool-pin.listing.json');
	const pin = await runtime.toolPin(listing);
	assert.equal(pin.schema, 'milliframe.agent_payload_cdr.tool_pin.v1');
	assert.deepEqual(pin, JSON.parse(new TextDecoder().decode(read('tool-pin.json'))));
	assert.deepEqual(await runtime.toolPin(new TextDecoder().decode(listing)), pin);
	await assert.rejects(runtime.toolPin('not json'), (error) => error instanceof ValidationError && error.code === 'request_refused' && /not pinned/.test(error.message));
	const stale = await mounted('agent-payload-cdr', { tamper: (raw, kind) => (kind === 'pin' ? raw.replace(/"sha256":"sha256:[0-9a-f]/, '"sha256":"sha256:0') : raw) });
	await assert.rejects(stale.runtime.toolPin(listing), (error) => error instanceof VerificationError && error.codes.includes('digest_mismatch'));
	await assert.rejects((await mounted('doc-redact')).runtime.toolPin(listing), /agent-payload-cdr's bundle's/);
	assert.equal((await mounted('doc-redact')).runtime.rulebook().version, '2026.12.0');
	assert.throws(() => runtime.rulebook(), /doc-redact's bundle's/);
});

test('a multi-gigabyte model file is judged from the slices the gate asks for, never read whole', async () => {
	const { glue, runtime, pack } = await mounted('agent-payload-cdr');
	const size = 7 * 2 ** 30 + 12345;
	const file = hugeSafetensors(size);
	const audit = await runtime.auditWeightFile(file);
	assert.equal(audit.report.verdict, 'pass');
	assert.equal(audit.report.format, 'safetensors');
	assert.equal(audit.fileBytes, size);
	assert.equal(audit.reads, 2);
	assert.equal(audit.bytesRead, 8 + file.headerBytes);
	assert.equal(file.stats.sliced, 8 + file.headerBytes);
	assert.deepEqual(file.stats.slices, [[0, 8], [8, 8 + file.headerBytes]]);
	assert.equal(glue.calls.filter((call) => call.name === 'Window.free').length, 1);

	// By the mounted pack's rulebook, with its options read as a request's are.
	const byPack = await pack.auditWeightFile(hugeSafetensors(size), { allowedGlobals: [['collections', 'OrderedDict']], trustedDomains: ['com.example'] });
	assert.equal(byPack.report.engine.rulebook_version, '2026.12.0');
	assert.deepEqual(JSON.parse(glue.calls.findLast((call) => call.name === 'audit_window').request), {
		model_options: { 'agent-payload-cdr': { allowed_globals: [['collections', 'OrderedDict']], extension: 'safetensors', trusted_domains: ['com.example'] } }
	});
	await assert.rejects(runtime.auditWeightFile(hugeSafetensors(size), { trustedDomains: ['com.example'] }), /mounted pack's options/);
	await assert.rejects(runtime.auditWeightFile(hugeSafetensors(size), { extension: 'safe.tensors' }), ValidationError);

	// The engine's own last answer for a 67-byte pickle that calls getcwd, held to its own seal and to the file's length
	// (the stand-in gate reads 67 bytes of its own: no pickle is kept in this repository).
	const recordedAudit = await (await mounted('agent-payload-cdr', { pickle: true })).runtime.auditWeightFile(Object.assign(new Blob([new Uint8Array(67)]), { name: 'weights.pkl' }));
	assert.equal(recordedAudit.report.verdict, 'quarantine');
	assert.deepEqual(recordedAudit.report.reason_codes.map((reason) => reason.code), ['WEIGHT_PICKLE_UNSAFE_GLOBAL_OR_REDUCE']);
	assert.equal(recordedAudit.report.input.sha256, null);
});

test('a weight gate that refuses, loops, or answers for another file is never taken at its word', async () => {
	const big = () => hugeSafetensors(3 * 2 ** 30);
	await assert.rejects((await mounted('agent-payload-cdr', { refuse: true })).runtime.auditWeightFile(big()), (error) => error instanceof ValidationError && error.code === 'request_refused');
	await assert.rejects((await mounted('agent-payload-cdr', { stuck: true })).runtime.auditWeightFile(big()), (error) => error instanceof LocalRuntimeError && /asked again/.test(error.message));
	await assert.rejects((await mounted('agent-payload-cdr', { badSeal: true })).runtime.auditWeightFile(big()), (error) => error instanceof VerificationError && error.codes.includes('result_mismatch'));
	await assert.rejects((await mounted('agent-payload-cdr', { wrongSize: true })).runtime.auditWeightFile(big()), (error) => error instanceof VerificationError && error.codes.includes('input_mismatch'));
	const { runtime } = await mounted('agent-payload-cdr');
	const short = { ...big(), slice: () => ({ arrayBuffer: async () => new ArrayBuffer(3) }) };
	await assert.rejects(runtime.auditWeightFile(short), /the file changed while it was judged/);
	await assert.rejects(runtime.auditWeightFile({ size: -1, slice() {} }), ValidationError);
	await assert.rejects(runtime.auditWeightFile(new Uint8Array(4)), ValidationError);
	await assert.rejects((await mounted('doc-redact')).pack.auditWeightFile(big()), /auditWeightFile\(\) runs agent-payload-cdr/);
});

test('the checks of a client run on a browser pack as on a server, held the same', async () => {
	const redact = new MilliframeClient({ runtime: 'browser_wasm', localAdapter: (await mounted('doc-redact')).pack });
	const redacted = await redact.redactPdf(PDF, { rules: ['us_ssn', 'email'], terms: OPTIONS['doc-redact'].deny_terms, regions: OPTIONS['doc-redact'].regions, exemption: 'PII' });
	assert.equal(redacted.payload.name, 'redacted_pdf');
	await assert.rejects(redact.auditPdf(PDF), /auditPdf\(\) runs doc-forensics; this browser pack mounts doc-redact/);
	await assert.rejects(redact.redactPdf(PDF, { waitTimeoutMs: 10 }), /say how a Cloud job is waited for/);
	const cdr = new MilliframeClient({ runtime: 'browser_wasm', localAdapter: (await mounted('agent-payload-cdr')).pack });
	// The request reads the message as a payload, and the answer (the engine's wasm32 build's own) binds that request.
	const sanitized = await cdr.sanitizePayload(new TextDecoder().decode(MESSAGE));
	assert.equal(sanitized.payload.name, 'sanitized_payload');
	assert.equal(sanitized.event.delivery_mode, 'browser_wasm');
	assert.equal(sanitized.event.custody.params_sha256, await computeParamsSha256({ models: ['agent-payload-cdr'], modelOptions: { 'agent-payload-cdr': { input: 'payload' } }, output: 'both' }));
	// The same pack run with other options than the ones it was asked for is refused: its answer is to another request.
	const asText = new MilliframeClient({ runtime: 'browser_wasm', localAdapter: (await mounted('agent-payload-cdr')).pack });
	await assert.rejects(asText.sanitizePayload(MESSAGE, { asText: true }), (error) => error instanceof VerificationError && error.codes.includes('request_mismatch'));
	const forensics = new MilliframeClient({ runtime: 'browser_wasm', localAdapter: (await mounted('doc-forensics')).pack });
	assert.equal((await forensics.auditPdf(PDF)).event.fused_verdict, 'ok');
	// An answer with no custody record vouches for nothing: a check refuses it.
	const unrecorded = { models: () => ({ 'doc-forensics': '1' }), analyze: () => ({ ...JSON.parse(recorded('doc-forensics-json').line), custody: null }) };
	await assert.rejects(new MilliframeClient({ runtime: 'browser_wasm', localAdapter: unrecorded }).auditPdf(PDF), (error) => error instanceof VerificationError && error.codes.includes('receipt_missing'));
});

/** Two ports of one channel: the page's and the worker's, with the structured clone and transfers a browser makes. */
function channel(t) {
	const { port1, port2 } = new MessageChannel();
	t.after(() => {
		port1.close();
		port2.close();
	});
	return { page: port1, worker: port2 };
}

test('a pack worker runs the pack off the page, and the page holds every answer', async (t) => {
	const { page, worker } = channel(t);
	const stop = servePackWorker(worker, { bindings: makeGlue('doc-redact') });
	t.after(stop);
	const pack = new BrowserPackWorker(page, { timeoutMs: 5_000 });
	const info = await pack.init({ wasmBytes: WASM });
	assert.deepEqual(info, { version: 'milliframe-engine 0.1.0', devKeys: false, engineBundleHash: sha256(WASM) });
	assert.equal(WASM.byteLength > 0, true, 'the page keeps its own bytes');
	assert.deepEqual(await pack.mount(PACK, { hostname: 'app.example.com' }), { 'doc-redact': '2026.12.0' });
	assert.deepEqual(pack.models(), { 'doc-redact': '2026.12.0' });

	const input = PDF.slice();
	const { event, payload } = await pack.redact(input, { modelOptions: OPTIONS });
	assert.equal(event.models['doc-redact'].verdict, 'redacted');
	assert.equal(payload.sha256, sha256(payload.bytes));
	assert.deepEqual(input, PDF, 'what was sent is copied: the page\'s bytes stay as they were');

	const client = new MilliframeClient({ runtime: 'browser_wasm', localAdapter: pack });
	assert.equal((await client.analyze({ data: PDF, model: 'doc-redact', payload: true })).payload.name, 'redacted_pdf');
	assert.equal((await client.analyze({ data: PDF, model: 'doc-redact' })).fused_verdict, 'flag_segment');
	assert.equal((await client.status()).open, true);
	assert.deepEqual((await pack.rulebook()).exemptions, ['(b)(6)', 'PII']);
	assert.equal((await pack.rulebook({ mounted: false })).version, '2026.12.0');
	await assert.rejects(pack.disarm(MESSAGE), (error) => error instanceof ValidationError && /mounts doc-redact/.test(error.message));
	await assert.rejects(pack.toolPin('{}'), (error) => error instanceof ValidationError && /agent-payload-cdr's bundle's/.test(error.message));
	await assert.rejects(pack.init(), (error) => error instanceof LocalRuntimeError && /init\(\) comes before mount\(\)/.test(error.message));
	await assert.rejects(pack.redact(PDF, { modelOptions: { 'doc-redact': { deny_terms: ['x'] }, 'doc-forensics': {} } }), VerificationError);
	// A request this worker does not know (a page of another build) is answered with an error at once.
	const reply = new Promise((resolve) => page.addEventListener('message', (event) => event.data?.reply?.id === 999 && resolve(event.data.reply), { once: false }));
	page.postMessage({ channel: 'milliframe.pack-worker.v1', request: { id: 999, kind: 'transcode' } });
	assert.match((await reply).error.message, /does not answer "transcode"/);
	await pack.dispose();
	await assert.rejects(pack.redact(PDF), (error) => error instanceof LocalRuntimeError && /disposed/.test(error.message));
});

test('a worker that hands back other bytes than its pack bound is refused on the page', async (t) => {
	const { page, worker } = channel(t);
	t.after(servePackWorker(worker, { bindings: makeGlue('doc-redact', { flipPayload: true }) }));
	const pack = new BrowserPackWorker(page);
	await pack.init({ wasmHash: sha256(WASM) });
	await pack.mount(PACK);
	await assert.rejects(pack.redact(PDF), (error) => error instanceof VerificationError && error.codes.includes('output_mismatch'));
	await pack.dispose();
});

test('a pack worker sanitizes, pins and judges a model file from its handle', async (t) => {
	const { page, worker } = channel(t);
	t.after(servePackWorker(worker, { bindings: makeGlue('agent-payload-cdr') }));
	const pack = new BrowserPackWorker(page);
	// mount() instantiates the bundle where init() did not; a digest is needed all the same.
	await assert.rejects(pack.mount(PACK), (error) => error instanceof ValidationError && /SHA-256 of its \.wasm file/.test(error.message));
	await pack.init({ wasmBytes: WASM });
	await pack.mount(PACK);
	assert.equal((await pack.disarm(MESSAGE)).payload.contentType, 'application/json');
	assert.equal((await pack.toolPin(read('tool-pin.listing.json'))).schema, 'milliframe.agent_payload_cdr.tool_pin.v1');
	await assert.rejects(pack.toolPin('nope'), (error) => error instanceof ValidationError && error.code === 'request_refused');
	// A real Blob goes as its handle, and the worker reads only what the gate asks for.
	const file = hugeSafetensors(4096, { tensors: 2 });
	const bytes = new Uint8Array(4096);
	bytes.set(new Uint8Array(await file.slice(0, 8 + file.headerBytes).arrayBuffer()));
	const blob = new Blob([bytes]);
	const audit = await pack.auditWeightFile(blob, { extension: 'safetensors' });
	assert.deepEqual([audit.report.verdict, audit.reads, audit.bytesRead, audit.fileBytes], ['pass', 2, 8 + file.headerBytes, 4096]);
	assert.equal((await pack.auditWeightFile(blob, { extension: 'safetensors', engine: true })).report.engine.rulebook_version, undefined);
	await assert.rejects(pack.auditWeightFile(blob, { engine: true, trustedDomains: ['x'] }), /mounted pack's options/);
	await pack.dispose();
});

test('requests that race the bundle\'s instantiation share one, and init() names the engine whatever came first', async (t) => {
	for (const initFirst of [true, false]) {
		const { page, worker } = channel(t);
		const glue = makeGlue('agent-payload-cdr', { web: true, slowInit: 30 });
		t.after(servePackWorker(worker, { bindings: glue }));
		const pack = new BrowserPackWorker(page);
		const listing = read('tool-pin.listing.json');
		const calls = initFirst ? [pack.init({ wasmHash: sha256(WASM) }), pack.toolPin(listing)] : [pack.toolPin(listing), pack.init({ wasmHash: sha256(WASM) })];
		await Promise.all(calls);
		assert.deepEqual(await pack.mount(PACK), { 'agent-payload-cdr': '2026.12.0' }, `init first: ${initFirst}`);
		assert.equal(glue.calls.find((call) => call.name === 'Mounted').options.engine_bundle_hash, sha256(WASM));
		await pack.dispose();
	}
});

test('a pack worker on a thread of its own: a crash or a hang ends each request with an error', async () => {
	const thread = new Worker(new URL('./fixtures/pack-worker.mjs', import.meta.url), { workerData: { pack: 'doc-redact' } });
	const port = {
		postMessage: (message, transfer) => thread.postMessage(message, transfer),
		addEventListener: (type, listener) => thread.on(type === 'message' ? 'message' : 'error', type === 'message' ? (data) => listener({ data }) : (error) => listener({ message: error.message })),
		removeEventListener: () => {},
		terminate: () => thread.terminate()
	};
	const pack = new BrowserPackWorker(port, { timeoutMs: 10_000 });
	await pack.init({ wasmBytes: WASM });
	await pack.mount(PACK);
	const { payload } = await pack.redact(PDF);
	assert.equal(payload.sha256, sha256(payload.bytes));
	await pack.dispose();

	// A worker that never answers: the request ends at its time limit.
	const silent = { postMessage() {}, addEventListener() {}, removeEventListener() {} };
	await assert.rejects(new BrowserPackWorker(silent, { timeoutMs: 20 }).mount(PACK), (error) => error instanceof LocalRuntimeError && /within 20 ms/.test(error.message));
	assert.throws(() => new BrowserPackWorker(silent, { timeoutMs: -1 }), ValidationError);
	// A worker that fails: every request in flight ends.
	const listeners = {};
	const failing = { postMessage() {}, addEventListener: (type, listener) => (listeners[type] = listener), removeEventListener() {} };
	const doomed = new BrowserPackWorker(failing, { timeoutMs: 0 }).mount(PACK);
	listeners.error({ message: 'out of memory' });
	await assert.rejects(doomed, /out of memory/);
});

test('the capabilities probe says whether the packs run here', async () => {
	const caps = await detectBrowserCapabilities();
	assert.equal(caps.webAssembly, true);
	assert.equal(typeof caps.workers, 'boolean');
	assert.equal(typeof caps.wasmSimd, 'boolean');
	assert.equal('recommendedBackend' in caps, false);
});

test('OpfsModelCache verifies SHA-256 on put, get, fetchAndCache, and evicts corrupt entries', async () => {
	const storage = makeMockStorageDirectory();
	const modelBytes = encoder.encode('a pack, cached');
	const goodSha = await sha256Bytes(modelBytes);
	let fetchCalls = 0;
	const cache = new OpfsModelCache({
		rootDirectory: storage.root,
		fetch: async () => {
			fetchCalls += 1;
			return new Response(modelBytes, { status: 200 });
		}
	});
	const first = await cache.fetchAndCache('doc-redact.mfpack', 'https://cdn.example.com/doc-redact.mfpack', goodSha);
	assert.equal(first.fromCache, false);
	assert.equal(fetchCalls, 1);
	assert.deepEqual(first.bytes, modelBytes);
	assert.deepEqual(await cache.list(), ['doc-redact.mfpack']);
	const second = await cache.fetchAndCache('doc-redact.mfpack', 'https://cdn.example.com/doc-redact.mfpack', goodSha);
	assert.equal(second.fromCache, true);
	assert.equal(fetchCalls, 1);
	assert.equal(await cache.has('doc-redact.mfpack', goodSha), true);
	storage.dirs.get('milliframe-models-v1').set('doc-redact.mfpack', encoder.encode('corrupted!'));
	assert.equal(await cache.get('doc-redact.mfpack', goodSha), null);
	assert.deepEqual(await cache.list(), []);
	await assert.rejects(cache.put('bad.bin', modelBytes, `sha256:${'0'.repeat(64)}`), LocalRuntimeError);
	assert.deepEqual(await cache.list(), []);
	await assert.rejects(cache.get('../escape', goodSha), ValidationError);
});
