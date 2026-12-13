// Browser / Edge WASM adapter, OPFS SHA-256 model cache, and Web Worker RPC tests.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
	LocalRuntimeError,
	MilliframeClient,
	ValidationError,
	sha256Bytes
} from '../dist/index.js';
import {
	BROWSER_MODEL_PROFILES,
	BrowserRedactorWorker,
	OpfsModelCache,
	WasmRuntime,
	attachRedactorWorkerHost,
	detectBrowserCapabilities
} from '../dist/browser/index.js';

const encoder = new TextEncoder();

function makeMockWasmBindings({ devKeys = false } = {}) {
	let freedCount = 0;
	let lastMountOptions = null;

	class MockMounted {
		constructor(bundle, optionsJson) {
			if (bundle.byteLength === 0) {
				throw new Error('empty bundle archive');
			}
			lastMountOptions = JSON.parse(optionsJson);
			this.freed = false;
		}
		models() {
			return JSON.stringify({ 'doc-forensics': '2026.12.0' });
		}
		trial_notice() {
			return '[milliframe-trial] 9 days left';
		}
		analyze(input, requestJson) {
			const req = JSON.parse(requestJson);
			if (req.mode === 'shadow' && input.byteLength < 4) {
				return JSON.stringify({
					error: { code: 'request_refused', reasons: ['input too short for test'] }
				});
			}
			return JSON.stringify({
				schema_version: '1.0.0',
				session_id: req.session_id ?? 'sess_wasm_001',
				delivery_mode: lastMountOptions.delivery_mode,
				mode: req.mode ?? 'enforce',
				runtime_ms: 0.42,
				engine_bundle: lastMountOptions.engine_bundle,
				engine_bundle_hash: lastMountOptions.engine_bundle_hash,
				model_versions: { 'doc-forensics': '2026.12.0' },
				models: { 'doc-forensics': { byte_length: input.byteLength } },
				ok: true,
				fused_verdict: 'ok',
				reason_codes: []
			});
		}
		free() {
			this.freed = true;
			freedCount += 1;
		}
	}

	return {
		bindings: {
			version: () => 'milliframe-wasm 0.1.0',
			dev_keys: () => devKeys,
			verify_pack: (bundle, runGolden) =>
				bundle.byteLength > 0
					? JSON.stringify({ ok: true, report: { model_id: 'doc-forensics', golden: runGolden ? 'passed' : 'not_run' } })
					: JSON.stringify({ ok: false, problems: ['empty archive'] }),
			verify_license: (token, nowUnix, hostname) =>
				token === 'valid-browser-token'
					? JSON.stringify({
							ok: true,
							jti: 'lic_BROWSER01',
							tier: 'pro',
							models: ['doc-forensics'],
							watermark: false,
							max_clip_sec: null,
							exp: nowUnix + 86400,
							terms: { hostname }
						})
					: JSON.stringify({ ok: false, problems: ['invalid signature'] }),
			Mounted: MockMounted
		},
		stats: () => ({ freedCount, lastMountOptions })
	};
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
							pending = data instanceof Uint8Array ? new Uint8Array(data) : new Uint8Array(data);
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

function makeMockPortPair() {
	const aListeners = new Map([['message', new Set()], ['error', new Set()]]);
	const bListeners = new Map([['message', new Set()], ['error', new Set()]]);

	const makePort = (own, peer) => ({
		postMessage(message) {
			queueMicrotask(() => {
				for (const fn of peer.get('message')) fn({ data: message });
			});
		},
		addEventListener(type, fn) {
			own.get(type)?.add(fn);
		},
		removeEventListener(type, fn) {
			own.get(type)?.delete(fn);
		},
		terminate() {
			own.get('message').clear();
			own.get('error').clear();
		}
	});

	return {
		clientPort: makePort(aListeners, bListeners),
		workerPort: makePort(bListeners, aListeners)
	};
}

test('WasmRuntime refuses dev_keys by default and mounts/analyzes packs locally', async () => {
	const devMock = makeMockWasmBindings({ devKeys: true });
	await assert.rejects(WasmRuntime.init(devMock.bindings), (err) => err instanceof LocalRuntimeError);

	const devAllowed = await WasmRuntime.init(devMock.bindings, { allowDevKeys: true });
	assert.equal(devAllowed.devKeys(), true);

	const wasmBytes = encoder.encode('mock-wasm-binary');
	const expectedWasmHash = await sha256Bytes(wasmBytes);
	const prodMock = makeMockWasmBindings({ devKeys: false });
	const runtime = await WasmRuntime.init(prodMock.bindings, { wasmBytes });

	assert.equal(runtime.version(), 'milliframe-wasm 0.1.0');
	assert.equal(runtime.engineBundleHash(), expectedWasmHash);

	const packBytes = encoder.encode('signed-pack-bytes');
	const verified = runtime.verifyPack(packBytes, { runGolden: true });
	assert.equal(verified.ok, true);
	assert.equal(verified.report.golden, 'passed');
	assert.equal(runtime.verifyPack(new Uint8Array(0)).ok, false);

	const licOk = runtime.verifyLicense('valid-browser-token', { nowUnix: 1796086800, hostname: 'app.example.com' });
	assert.equal(licOk.ok, true);
	assert.equal(licOk.tier, 'pro');
	assert.equal(runtime.verifyLicense('bad-token', { nowUnix: 1796086800 }).ok, false);

	const mounted = runtime.mount(packBytes, { hostname: 'app.example.com' });
	assert.deepEqual(mounted.models(), { 'doc-forensics': '2026.12.0' });
	assert.equal(mounted.trialNotice(), '[milliframe-trial] 9 days left');
	assert.equal(prodMock.stats().lastMountOptions.engine_bundle_hash, expectedWasmHash);

	// Direct analyze and MilliframeClient browser_wasm integration
	const client = new MilliframeClient({ runtime: 'browser_wasm', localAdapter: mounted });
	const st = await client.status();
	assert.equal(st.open, true);
	assert.deepEqual(st.models, { 'doc-forensics': '2026.12.0' });

	const event = await client.analyze({
		data: encoder.encode('%PDF-1.7 client-side check'),
		model: 'doc-forensics',
		sessionId: 'sess_browser_1'
	});
	assert.equal(event.ok, true);
	assert.equal(event.delivery_mode, 'browser_wasm');
	assert.equal(event.engine_bundle_hash, expectedWasmHash);

	// Refusal maps to ValidationError
	assert.throws(
		() => mounted.analyze(new Uint8Array([1, 2]), { mode: 'shadow' }),
		(err) => err instanceof ValidationError && err.reasons.includes('input too short for test')
	);

	// Dispose frees underlying WASM instance and prevents reuse
	mounted.dispose();
	assert.equal(mounted.isDisposed, true);
	assert.equal(prodMock.stats().freedCount, 1);
	assert.throws(() => mounted.analyze(encoder.encode('%PDF-1.7')), LocalRuntimeError);
});

test('OpfsModelCache verifies SHA-256 on put, get, fetchAndCache, and evicts corrupt entries', async () => {
	const storage = makeMockStorageDirectory();
	const modelBytes = encoder.encode('quantized-model-weights-v1');
	const goodSha = await sha256Bytes(modelBytes);
	let fetchCalls = 0;

	const cache = new OpfsModelCache({
		rootDirectory: storage.root,
		fetch: async () => {
			fetchCalls += 1;
			return new Response(modelBytes, { status: 200 });
		}
	});

	// Cache miss -> fetches, verifies, caches
	const first = await cache.fetchAndCache('pii-video-nano.bin', 'https://cdn.example.com/model.bin', goodSha);
	assert.equal(first.fromCache, false);
	assert.equal(fetchCalls, 1);
	assert.deepEqual(first.bytes, modelBytes);
	assert.deepEqual(await cache.list(), ['pii-video-nano.bin']);

	// Cache hit -> zero network fetch
	const second = await cache.fetchAndCache('pii-video-nano.bin', 'https://cdn.example.com/model.bin', goodSha);
	assert.equal(second.fromCache, true);
	assert.equal(fetchCalls, 1);
	assert.equal(await cache.has('pii-video-nano.bin', goodSha), true);

	// Corrupt stored entry is detected and automatically evicted
	storage.dirs.get('milliframe-models-v1').set('pii-video-nano.bin', encoder.encode('corrupted!'));
	assert.equal(await cache.get('pii-video-nano.bin', goodSha), null);
	assert.deepEqual(await cache.list(), []);

	// Mismatched hash on put is rejected before persisting
	await assert.rejects(
		cache.put('bad.bin', modelBytes, `sha256:${'0'.repeat(64)}`),
		(err) => err instanceof LocalRuntimeError
	);
	assert.deepEqual(await cache.list(), []);

	// Invalid cache key is rejected
	await assert.rejects(cache.get('../escape', goodSha), ValidationError);
});

test('BrowserRedactorWorker RPC executes document and frame pipelines cleanly', async () => {
	const caps = await detectBrowserCapabilities();
	assert.equal(typeof caps.wasmSimd, 'boolean');
	assert.equal(BROWSER_MODEL_PROFILES.wasm_fast.inputWidth, 640);
	assert.equal(BROWSER_MODEL_PROFILES.wasm_fast.inputHeight, 384);

	const { clientPort, workerPort } = makeMockPortPair();
	let disposedInWorker = false;

	const detach = attachRedactorWorkerHost(workerPort, {
		init(payload) {
			return { ready: true, backend: payload.backend ?? 'wasm_int8', modelId: payload.modelId };
		},
		status() {
			return { ready: true, backend: 'wasm_int8', modelId: 'pii-video' };
		},
		analyzeDocument(payload) {
			return {
				schema_version: '1.0.0',
				session_id: payload.sessionId ?? 'sess_worker_1',
				delivery_mode: 'browser_wasm',
				mode: payload.mode ?? 'enforce',
				runtime_ms: 1.5,
				engine_bundle: 'milliframe-wasm 0.1.0',
				engine_bundle_hash: `sha256:${'2'.repeat(64)}`,
				model_versions: { 'doc-forensics': '2026.12.0' },
				models: { 'doc-forensics': { bytes: payload.bytes.byteLength } },
				ok: true,
				fused_verdict: 'ok',
				reason_codes: []
			};
		},
		processFrame(frame) {
			const masked = new Uint8Array(frame.rgba.byteLength);
			masked.fill(255);
			return {
				ptsMs: frame.ptsMs,
				runtimeMs: 4.5,
				detections: [{ bbox: [0.1, 0.2, 0.3, 0.4], label: 'face', confidence: 0.95, trackId: 1 }],
				maskedRgba: masked
			};
		},
		dispose() {
			disposedInWorker = true;
		}
	});

	const worker = new BrowserRedactorWorker(clientPort, { timeoutMs: 2_000 });
	const initStatus = await worker.init({ backend: 'wasm_int8', modelId: 'pii-video' });
	assert.equal(initStatus.ready, true);
	assert.equal(initStatus.backend, 'wasm_int8');

	const docEvent = await worker.analyzeDocument(encoder.encode('%PDF-1.7 worker doc'), {
		models: ['doc-forensics'],
		sessionId: 'sess_worker_doc'
	});
	assert.equal(docEvent.ok, true);
	assert.equal(docEvent.models['doc-forensics'].bytes, 19);

	const rgba = new Uint8Array(2 * 2 * 4);
	const frameOut = await worker.processFrame({ rgba, width: 2, height: 2, ptsMs: 33 });
	assert.equal(frameOut.ptsMs, 33);
	assert.equal(frameOut.detections.length, 1);
	assert.equal(frameOut.detections[0].label, 'face');
	assert.equal(frameOut.maskedRgba.byteLength, 16);
	assert.equal(frameOut.maskedRgba[0], 255);

	// Bad RGBA buffer length rejected client-side
	await assert.rejects(
		worker.processFrame({ rgba: new Uint8Array(3), width: 2, height: 2, ptsMs: 0 }),
		ValidationError
	);

	await worker.dispose();
	detach();
	assert.equal(disposedInWorker, true);
	await assert.rejects(worker.status(), LocalRuntimeError);
});
