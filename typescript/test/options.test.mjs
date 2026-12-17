// Every analyze() option a runtime would leave unread is refused with ValidationError, and nothing is sent or run: a
// Cloud job's own options on a self-hosted server and a browser pack, a version pin where the pack is the one mounted,
// and an output the answer would not bind.
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { after, before, beforeEach, test } from 'node:test';
import { MilliframeClient, ValidationError, status } from '../dist/index.js';

/** Each option of a Cloud job, with a value a caller could mean: none of them does anything off the Cloud. */
const JOB_OPTIONS = {
	preset: 'faces',
	chunkSec: 60,
	outputTtlSec: 3600,
	webhookUrl: 'https://hooks.example.invalid/milliframe',
	maxDurationSec: 720,
	sandbox: true,
	idempotencyKey: 'options-0001',
	wait: true,
	pollIntervalMs: 500,
	waitTimeoutMs: 30_000
};

/** An event that holds as it is: no receipt, and nothing it says contradicts the rest. */
const EVENT = {
	schema_version: '1.0.0',
	session_id: 'sess_options_1',
	delivery_mode: 'self_hosted_container',
	mode: 'enforce',
	runtime_ms: 1,
	engine_bundle: 'milliframe-engine 0.1.0',
	engine_bundle_hash: `sha256:${'1'.repeat(64)}`,
	model_versions: { 'doc-forensics': '2026.12.0' },
	unavailable_modalities: [],
	models: { 'doc-forensics': { revisions: 1 } },
	ok: true,
	fused_verdict: 'ok',
	reason_codes: [],
	custody: null
};

const seen = [];
const server = createServer((request, response) => {
	request.resume();
	request.on('end', () => {
		seen.push({ method: request.method, url: request.url, headers: request.headers });
		response.writeHead(200, { 'content-type': 'application/json' });
		response.end(JSON.stringify(EVENT));
	});
});
let base = '';
before(async () => {
	await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
	base = `http://127.0.0.1:${server.address().port}`;
});
after(() => new Promise((resolve) => server.close(resolve)));

/** A browser pack that keeps each call it is given. */
const calls = [];
const adapter = {
	models: () => ({ 'doc-forensics': '2026.12.0' }),
	analyze: (_input, options) => {
		calls.push(options);
		return { ...EVENT, delivery_mode: 'browser_wasm' };
	}
};
beforeEach(() => {
	seen.length = 0;
	calls.length = 0;
});

const data = new TextEncoder().encode('%PDF-1.7\n');
const clients = () => ({
	cloud: new MilliframeClient({ apiKey: 'mf_key', baseUrl: base, maxRetries: 0 }),
	server: MilliframeClient.fromLocalServer(base, { maxRetries: 0 }),
	browser: new MilliframeClient({ runtime: 'browser_wasm', localAdapter: adapter })
});

/** `client.analyze(options)` is refused with `words` in the message, before any request or run. */
async function refused(client, words, options) {
	await assert.rejects(client.analyze({ data, ...options }), (error) => {
		assert.ok(error instanceof ValidationError, String(error));
		assert.equal(error.code, 'invalid_request');
		assert.match(error.message, words);
		return true;
	});
	assert.deepEqual(seen, []);
	assert.deepEqual(calls, []);
}

test("a Cloud job's options are refused off the Cloud", async () => {
	const { server: own, browser } = clients();
	for (const [client, here] of [[own, 'a self-hosted server'], [browser, 'a browser pack']]) {
		for (const [name, value] of Object.entries(JOB_OPTIONS)) {
			await refused(client, new RegExp(`^${name} is an option of a Cloud job.*${here}`), { model: 'doc-forensics', [name]: value });
		}
		await refused(client, /^preset, chunkSec, .*waitTimeoutMs are options of a Cloud job/, { model: 'doc-forensics', ...JOB_OPTIONS });
	}
});

test('a false flag asks for nothing', async () => {
	const { server: own, browser } = clients();
	for (const client of [own, browser]) {
		const event = await client.analyze({ data, model: 'doc-forensics', sandbox: false, wait: false, webhookUrl: undefined, preset: null });
		assert.equal(event.fused_verdict, 'ok');
	}
	assert.equal(seen.length, 1);
	assert.equal(calls.length, 1);
});

test("a remote file is a Cloud job's alone", async () => {
	const { server: own, browser } = clients();
	for (const client of [own, browser]) {
		await refused(client, /^sourceUri names a file a Cloud job reads from storage/, { data: undefined, sourceUri: 'r2://scratch/org/a.pdf' });
		// With data as well, the remote file was dropped before: refused all the same.
		await refused(client, /^sourceUri names a file/, { sourceUri: 'r2://scratch/org/a.pdf' });
	}
});

test('a server or a browser pack runs the pack it mounts, whatever a pin says', async () => {
	const { server: own, browser } = clients();
	for (const client of [own, browser]) {
		for (const pinned of [
			{ model: 'doc-forensics@2026.12' },
			{ models: ['doc-forensics@latest-stable'] },
			{ model: 'doc-forensics', modelVersions: { 'doc-forensics': '2026.12.0' } },
			{ modelVersions: { 'doc-forensics': '2026.12' } }
		]) {
			await refused(client, /version pin .*status\(\)\.models names its version/, pinned);
		}
	}
});

test('output must be what the answer binds', async () => {
	const { server: own, browser } = clients();
	for (const [output, payload] of [['both', false], ['media', false], ['json', true], ['media', true]]) {
		await refused(own, new RegExp(`^output: '${output}': .*output 'json'.*output 'both'`), { model: 'doc-forensics', output, payload });
	}
	for (const [output, payload] of [['both', false], ['media', false], ['json', true], ['media', true]]) {
		await refused(browser, new RegExp(`^output: '${output}': a browser pack answers with the event \\(output 'json'\\), .*payload: true \\(output 'both'\\)\\.$`), { model: 'doc-forensics', output, payload });
	}
	// What the answer binds is asked for: an event (json).
	await own.analyze({ data, model: 'doc-forensics', output: 'json' });
	await browser.analyze({ data, model: 'doc-forensics', output: 'json' });
	assert.equal(seen.length, 1);
	assert.equal(calls.length, 1);
});

test('what the data is may be said anywhere', async () => {
	// filename, contentType and mediaKind describe the data: a server is sent the content type, a browser pack reads the
	// data itself. A media kind that is none is refused all the same.
	const { server: own, browser } = clients();
	for (const client of [own, browser]) {
		await client.analyze({ data, filename: 'a.pdf', contentType: 'application/pdf', mediaKind: 'document', model: 'doc-forensics' });
		await assert.rejects(client.analyze({ data, mediaKind: 'spreadsheet', model: 'doc-forensics' }), (error) => error instanceof ValidationError && /mediaKind/.test(error.message));
	}
	assert.equal(seen[0].headers['content-type'], 'application/pdf');
});

test('how a job is waited for takes waiting', async () => {
	const { cloud } = clients();
	await refused(cloud, /^pollIntervalMs only says how analyze\(\) waits for the job: pass wait: true/, { filename: 'a.pdf', pollIntervalMs: 500 });
	await refused(cloud, /^waitTimeoutMs only says/, { filename: 'a.pdf', waitTimeoutMs: 30_000 });
	await refused(cloud, /^pollIntervalMs and waitTimeoutMs only say/, { filename: 'a.pdf', pollIntervalMs: 500, waitTimeoutMs: 30_000, wait: false });
});

test('the Cloud API has no server settings', async () => {
	const { cloud } = clients();
	await refused(cloud, /mode and sessionId are settings of a self-hosted server/, { filename: 'a.pdf', mode: 'shadow' });
	await refused(cloud, /mode and sessionId/, { filename: 'a.pdf', sessionId: 'sess_1' });
	await refused(cloud, /payload: true is for a self-hosted server/, { filename: 'a.pdf', payload: true });
});

test('a browser pack belongs to a browser client', () => {
	for (const runtime of ['cloud', 'self_hosted']) {
		assert.throws(
			() => new MilliframeClient({ runtime, apiKey: 'mf_key', localAdapter: adapter }),
			(error) => error instanceof ValidationError && /localAdapter is the pack a browser client/.test(error.message)
		);
	}
});

test("status() is the client's own request: a typed error, asked once, and no key sent", async () => {
	const refusing = createServer((request, response) => {
		seen.push({ method: request.method, url: request.url, headers: request.headers });
		response.writeHead(503, { 'content-type': 'application/json' });
		response.end(JSON.stringify({ error: 'not_open', message: 'The API is not open yet.' }));
	});
	await new Promise((resolve) => refusing.listen(0, '127.0.0.1', resolve));
	const previous = process.env.MILLIFRAME_API_KEY;
	process.env.MILLIFRAME_API_KEY = 'mf_key_from_the_environment';
	try {
		await assert.rejects(status({ baseUrl: `http://127.0.0.1:${refusing.address().port}` }), (error) => {
			assert.equal(error.name, 'ServiceUnavailableError');
			assert.equal(error.code, 'not_open');
			return true;
		});
	} finally {
		if (previous === undefined) delete process.env.MILLIFRAME_API_KEY;
		else process.env.MILLIFRAME_API_KEY = previous;
		await new Promise((resolve) => refusing.close(resolve));
	}
	assert.equal(seen.length, 1);
	assert.equal(seen[0].headers.authorization, undefined);
});
