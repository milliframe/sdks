// The checks of a client (auditPdf, auditOffice, redactPdf, sanitizePayload, auditWeights, readEvents) and fromEnv, on the
// Cloud API (a fake one, through fetch) and on a self-hosted server (a stand-in on a Unix socket). Every Cloud job here
// answers with what the engine wrote (fixtures/engine/): its event, its file, and the engine's own digests of the input,
// the result and the request it ran.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import {
	ApiError,
	JobFailedError,
	MilliframeClient,
	RateLimitError,
	ValidationError,
	VerificationError,
	computeCustodyDigest
} from '../dist/index.js';
import { ANSWERS, read, recorded } from './fixtures/wasm-glue.mjs';

const BASE = 'https://api.example.invalid';
const STORAGE = 'https://storage.example.invalid';
const PDF = read('invoice-with-identifiers.pdf');
const MESSAGE = read('tool-result-hidden-text.json');
const SIGNATURE = `${'A'.repeat(86)}==`;
const sha256 = (bytes) => `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
const RECORDED = { 'doc-forensics': 'doc-forensics-json', 'doc-redact': 'doc-redact', 'agent-payload-cdr': 'agent-payload-cdr' };

/**
 * A Cloud API in this process: uploads, jobs, and the files a finished job lists, answered as the API answers them. A
 * job's receipt binds the engine's recorded answer for its pack (`how.answer` changes it), signed on the Cloud's side.
 */
function fakeCloud(how = {}) {
	const seen = [];
	const files = new Map();
	const jobs = new Map();
	const answerFor = how.answer ?? ((job) => recorded(RECORDED[job.models[0]]));
	async function finish(job) {
		const answer = answerFor(job);
		const event = JSON.parse(answer.line);
		const eventsLine = encoderOf(`${answer.line}\n`);
		const outputs = { result: event.custody.outputs_sha256.result, events_jsonl: sha256(eventsLine) };
		const artifacts = { events_jsonl_url: `${STORAGE}/out/${job.job_id}/events.jsonl`, audit_certificate_url: `${STORAGE}/out/${job.job_id}/receipt.json` };
		files.set(artifacts.events_jsonl_url, how.events ? how.events(eventsLine) : eventsLine);
		for (const [name, digest] of Object.entries(event.custody.outputs_sha256)) {
			if (name === 'result') continue;
			outputs[name] = digest;
			if (answer.handed !== null && how.listPayload !== false) {
				const url = `${STORAGE}/out/${job.job_id}/${name}`;
				artifacts.structured_urls = { [name]: url };
				files.set(url, how.payload ? how.payload(answer.handed) : answer.handed);
			}
		}
		const custody = {
			input_sha256: event.custody.input_sha256,
			output_sha256: null,
			outputs_sha256: outputs,
			bundle_sha256s: event.custody.bundle_sha256s,
			pipeline_sha256s: event.custody.pipeline_sha256s,
			// The request the engine ran: the job's own where it is the recorded one.
			params_sha256: event.custody.params_sha256,
			signer_kind: 'milliframe_cloud_sig',
			signing_key_id: 'rcpt-key-test-0001',
			signature: SIGNATURE,
			signed_at_utc: '2026-12-16T00:01:00Z'
		};
		custody.digest_sha256 = await computeCustodyDigest(custody);
		Object.assign(job, { status: 'completed', completed_at_utc: '2026-12-16T00:01:00Z', artifacts, custody }, how.finished?.(job) ?? {});
	}
	const reply = (status, body) => new Response(typeof body === 'string' || body instanceof Uint8Array ? body : JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
	async function fetchImpl(input, init = {}) {
		const url = new URL(typeof input === 'string' ? input : input.url);
		const method = (init.method ?? 'GET').toUpperCase();
		const body = init.body === undefined ? null : await received(init.body);
		const headers = Object.fromEntries(new Headers(init.headers ?? {}).entries());
		seen.push({ method, url: url.href, path: url.pathname, headers, body });
		if (url.origin === STORAGE) {
			if (method === 'PUT') {
				files.set(url.href, body);
				return new Response(null, { status: 200 });
			}
			return files.has(url.href) ? new Response(files.get(url.href), { status: 200 }) : reply(404, { error: { code: 'not_found', message: 'no file' } });
		}
		if (method === 'POST' && url.pathname === '/v1/uploads') {
			const asked = JSON.parse(new TextDecoder().decode(body));
			const id = `up_${seen.length}`;
			return reply(201, {
				upload_id: id,
				upload_url: `${STORAGE}/uploads/${id}`,
				upload_method: 'PUT',
				upload_headers: { 'Content-Length': String(asked.size_bytes) },
				upload_expires_in_sec: 900,
				source_uri: `r2://scratch/org/uploads/${id}`
			});
		}
		if (method === 'POST' && url.pathname === '/v1/analyze') {
			if ((how.busy ?? 0) > 0) {
				how.busy -= 1;
				return new Response(JSON.stringify({ error: { code: 'concurrency_limit', message: 'As many jobs are running as this account runs at once.', limit: 1, in_flight: 1 } }), {
					status: 429,
					headers: { 'content-type': 'application/json', 'retry-after': '0' }
				});
			}
			const asked = JSON.parse(new TextDecoder().decode(body));
			const job = {
				schema_version: '1.0.0',
				job_id: `job_0CHECK${String(jobs.size + 1).padStart(6, '0')}`,
				status: 'queued',
				delivery_mode: 'cloud_batch',
				source_uri: asked.source_uri,
				media_kind: asked.media_kind,
				models: asked.models,
				model_options: how.statedOptions === undefined ? (asked.model_options ?? null) : how.statedOptions,
				output: asked.output,
				chunk_sec: null,
				output_ttl_sec: 3600,
				created_at_utc: '2026-12-16T00:00:00Z',
				polls: 0
			};
			jobs.set(job.job_id, job);
			const { polls, ...shown } = job;
			return reply(202, { job: shown, funding: 'sandbox', watermark: true, max_duration_sec: null, reserved: { unit: 'scan', units: 1 } });
		}
		const match = /^\/v1\/jobs\/([^/]+)$/.exec(url.pathname);
		if (method === 'GET' && match && jobs.has(match[1])) {
			const job = jobs.get(match[1]);
			job.polls += 1;
			if (job.status === 'queued' && job.polls > (how.pollsBeforeDone ?? 0)) await finish(job);
			const { polls, ...shown } = job;
			return reply(200, shown);
		}
		return reply(404, { error: { code: 'not_found', message: `${method} ${url.pathname}` } });
	}
	const client = new MilliframeClient({ apiKey: 'mf_test_key', baseUrl: BASE, fetch: fetchImpl, retryBackoffMs: 1 });
	return { client, seen, jobs, files };
}

const encoderOf = (text) => new TextEncoder().encode(text);

/** What a server receives of a request's body: all of it (a Blob read as the server reads it, whatever it refuses). */
async function received(body) {
	if (body instanceof ArrayBuffer) return new Uint8Array(body);
	if (body instanceof Blob) return new Uint8Array(await Blob.prototype.arrayBuffer.call(body));
	return new Uint8Array(await new Response(body).arrayBuffer());
}

/** A Blob that refuses to be read whole: a client reads it as a stream, a piece at a time, as fetch sends one. */
class Unread extends Blob {
	arrayBuffer() {
		throw new Error('a Blob is read as it goes out, never whole');
	}
	bytes() {
		throw new Error('a Blob is read as it goes out, never whole');
	}
	text() {
		throw new Error('a Blob is read as it goes out, never whole');
	}
}
const submitted = (seen) => seen.filter((request) => request.method === 'POST' && request.path === '/v1/analyze').map((request) => ({ ...request, json: JSON.parse(new TextDecoder().decode(request.body)) }));

test('auditPdf on the Cloud: one upload, one job submitted under a key of its own, waited for, its event held', async () => {
	const { client, seen } = fakeCloud({ pollsBeforeDone: 2 });
	const analysis = await client.auditPdf(PDF, { pollIntervalMs: 1 });
	assert.equal(analysis.event.fused_verdict, 'ok');
	assert.equal(analysis.payload, null);
	assert.equal(analysis.job.status, 'completed');
	assert.equal(analysis.job.custody.input_sha256, sha256(PDF));
	const [job] = submitted(seen);
	assert.deepEqual(job.json, { models: ['doc-forensics'], media_kind: 'document', source_uri: job.json.source_uri, output: 'json' });
	assert.match(job.headers['idempotency-key'], /^milliframe-[0-9a-f]{32}$/);
	assert.equal(seen.filter((request) => request.method === 'PUT').length, 1);
	assert.deepEqual(seen.find((request) => request.method === 'PUT').body, PDF);
	assert.equal(seen.find((request) => request.method === 'PUT').headers.authorization, undefined);
	assert.equal(seen.filter((request) => request.method === 'GET' && request.path.startsWith('/v1/jobs/')).length, 3);
	// evidenceText asks the pack for the file's own text.
	const asked = fakeCloud();
	await assert.rejects(asked.client.auditPdf(PDF, { evidenceText: true }), (error) => error instanceof VerificationError && error.codes.includes('request_mismatch'));
	assert.deepEqual(submitted(asked.seen)[0].json.model_options, { 'doc-forensics': { evidence_text: true } });
	await assert.rejects(client.auditPdf(PDF, { evidenceText: 'yes' }), ValidationError);
});

test('redactPdf on the Cloud fetches the redacted PDF the job lists and holds it to its receipt', async () => {
	const { client, seen } = fakeCloud();
	const { event, payload, job } = await client.redactPdf(PDF);
	assert.equal(event.models['doc-redact'].verdict, 'redacted');
	assert.deepEqual([payload.name, payload.filename, payload.contentType], ['redacted_pdf', 'redacted.pdf', 'application/pdf']);
	assert.equal(payload.sha256, job.custody.outputs_sha256.redacted_pdf);
	assert.equal(payload.sha256, sha256(payload.bytes));
	assert.equal(submitted(seen)[0].json.output, 'both');
	// The key never goes to a storage link.
	assert.ok(seen.filter((request) => request.url.startsWith(STORAGE)).every((request) => request.headers.authorization === undefined));
});

test('a Cloud answer that does not hold is refused: another file, another request, no file, another event', async () => {
	const flipped = fakeCloud({ payload: (bytes) => Uint8Array.from(bytes, (byte, index) => (index === bytes.length - 3 ? byte ^ 1 : byte)) });
	await assert.rejects(flipped.client.redactPdf(PDF), (error) => error instanceof VerificationError && error.codes.includes('output_mismatch'));
	const unlisted = fakeCloud({ listPayload: false });
	await assert.rejects(unlisted.client.redactPdf(PDF), (error) => error instanceof VerificationError && error.codes.includes('payload_missing') && /states no link/.test(error.message));
	const events = fakeCloud({ events: (bytes) => Uint8Array.from([...bytes, 0x0a]) });
	await assert.rejects(events.client.auditPdf(PDF), (error) => error instanceof VerificationError && error.codes.includes('output_mismatch'));
	// The job states the request its receipt binds, and that is not the one sent: the client holds its own.
	const terms = ['Jordan Example'];
	const other = fakeCloud({ statedOptions: null });
	await assert.rejects(other.client.redactPdf(PDF, { terms }), (error) => error instanceof VerificationError && error.codes.includes('request_mismatch') && /what ran is not what was asked/.test(error.message));
	assert.deepEqual(submitted(other.seen)[0].json.model_options, { 'doc-redact': { deny_terms: terms } });
	// The job's own statement of its request against its receipt.
	const stated = fakeCloud({ statedOptions: { 'doc-redact': { fill: 'white' } } });
	await assert.rejects(stated.client.redactPdf(PDF), (error) => error instanceof VerificationError && error.codes.includes('request_mismatch'));
	// Another file was checked than the one uploaded.
	await assert.rejects(fakeCloud().client.auditPdf(Uint8Array.from([...PDF, 0x0a])), (error) => error instanceof VerificationError && error.codes.includes('input_mismatch'));
	// A receipt not signed by the Cloud.
	const unsigned = fakeCloud({ finished: (job) => ({ custody: { ...job.custody, signer_kind: 'none', signing_key_id: null, signature: null, signed_at_utc: null } }) });
	await assert.rejects(unsigned.client.auditPdf(PDF), VerificationError);
	const bare = fakeCloud({ finished: () => ({ custody: null }) });
	await assert.rejects(bare.client.auditPdf(PDF), (error) => error instanceof VerificationError && error.codes.includes('receipt_missing'));
});

test('a Cloud job that ends without an answer is a JobFailedError, as waitForJob says it', async () => {
	const failed = fakeCloud({ finished: () => ({ status: 'failed', error: { code: 'rejected_corrupt', message: 'the file could not be read', retryable: false } }) });
	await assert.rejects(failed.client.auditPdf(PDF), (error) => {
		assert.ok(error instanceof JobFailedError && error instanceof ApiError);
		assert.deepEqual([error.code, error.retryable, error.jobId], ['rejected_corrupt', false, 'job_0CHECK000001']);
		assert.match(error.message, /ended failed \(rejected_corrupt\): the file could not be read/);
		return true;
	});
	const expired = fakeCloud({ finished: () => ({ status: 'expired' }) });
	await assert.rejects(expired.client.redactPdf(PDF), (error) => error instanceof JobFailedError && error.code === 'expired');
	const silent = fakeCloud({ finished: () => ({ status: 'failed', error: null }) });
	await assert.rejects(silent.client.auditPdf(PDF), (error) => error instanceof JobFailedError && error.code === 'job_failed');
	const waiting = fakeCloud({ finished: () => ({ status: 'failed', error: { code: 'internal', message: 'try again', retryable: true } }) });
	const job = await waiting.client.createJob({ data: PDF, filename: 'a.pdf', model: 'doc-forensics' });
	await assert.rejects(waiting.client.waitForJob(job.job_id, { pollIntervalMs: 1, throwOnFailure: true }), (error) => error instanceof JobFailedError && error.retryable === true);
	const slow = fakeCloud({ pollsBeforeDone: 50 });
	await assert.rejects(slow.client.auditPdf(PDF, { pollIntervalMs: 1, waitTimeoutMs: 20 }), /Timed out/);
});

test('a check waits for room where the account runs as many jobs as it may, under the same key, within its time', async () => {
	const busy = fakeCloud({ busy: 5 });
	const analysis = await busy.client.auditPdf(PDF, { pollIntervalMs: 1 });
	assert.equal(analysis.event.fused_verdict, 'ok');
	const submissions = busy.seen.filter((request) => request.method === 'POST' && request.path === '/v1/analyze');
	assert.equal(submissions.length, 6);
	assert.equal(new Set(submissions.map((request) => request.headers['idempotency-key'])).size, 1, 'one key for every submission');
	assert.equal(busy.seen.filter((request) => request.method === 'PUT').length, 1, 'uploaded once');
	const full = fakeCloud({ busy: Number.POSITIVE_INFINITY });
	await assert.rejects(full.client.auditPdf(PDF, { pollIntervalMs: 5, waitTimeoutMs: 40 }), (error) => error instanceof RateLimitError && error.code === 'concurrency_limit');
	// How the job is waited for is said before anything is uploaded or submitted.
	const early = fakeCloud();
	for (const options of [{ waitTimeoutMs: 0 }, { pollIntervalMs: -1 }, { waitTimeoutMs: Number.NaN }]) {
		await assert.rejects(early.client.auditPdf(PDF, options), ValidationError, JSON.stringify(options));
	}
	assert.equal(early.seen.length, 0);
});

test('a Blob checked on the Cloud is read as it is sent, and held by the digest taken of it', async () => {
	const { client, seen } = fakeCloud();
	const redaction = await client.redactPdf(new Unread([PDF]));
	assert.equal(redaction.payload.name, 'redacted_pdf');
	assert.equal(redaction.job.custody.input_sha256, sha256(PDF));
	const changed = await client.auditPdf(new Unread([PDF, encoderOf('\n')])).catch((error) => error);
	assert.ok(changed instanceof VerificationError && changed.codes.includes('input_mismatch'), String(changed));
	const puts = seen.filter((request) => request.method === 'PUT');
	assert.deepEqual(
		puts.map((put) => [sha256(put.body), put.headers['content-length']]),
		[[sha256(PDF), String(PDF.length)], [sha256(Buffer.concat([PDF, Buffer.from('\n')])), String(PDF.length + 1)]]
	);
	await assert.rejects(client.uploadBytes(new Blob([]), { filename: 'empty.pdf' }), ValidationError);
});

test('readEvents reads a held job\'s events, and holds the one event a document job writes to its receipt', async () => {
	const { client } = fakeCloud();
	const { job, event } = await client.redactPdf(PDF);
	const events = await client.readEvents(job);
	assert.equal(events.length, 1);
	assert.deepEqual(events[0], event);
	const tampered = { ...job, custody: { ...job.custody, outputs_sha256: { ...job.custody.outputs_sha256, result: `sha256:${'0'.repeat(64)}` } } };
	tampered.custody.digest_sha256 = await computeCustodyDigest(tampered.custody);
	await assert.rejects(client.readEvents(tampered), (error) => error instanceof VerificationError && error.codes.includes('result_mismatch'));
	await assert.rejects(MilliframeClient.fromLocalServer().readEvents(job), /a self-hosted server and a browser pack answer with the event itself/);
});

test('the Cloud runs the packs a job names: no pack is chosen for one that names none', async () => {
	const { client, seen } = fakeCloud();
	for (const call of [() => client.createJob({ data: PDF, filename: 'a.pdf' }), () => client.analyze({ data: PDF, filename: 'invoice.pdf' }), () => client.createJob({ data: PDF, filename: 'a.pdf', models: [] })]) {
		await assert.rejects(call(), (error) => error instanceof ValidationError && /Name the pack to run|between 1 and 32/.test(error.message));
	}
	assert.equal(seen.length, 0, 'nothing was sent');
	assert.equal((await client.createJob({ data: PDF, filename: 'a.pdf', model: 'doc-forensics' })).models[0], 'doc-forensics');
});

test('sanitizePayload, auditOffice and auditWeights send the request their pack reads', async () => {
	const { client, seen } = fakeCloud({ answer: () => recorded('doc-forensics-json') });
	// Each is refused here (the job answers with another pack's run), after its request went out as stated.
	await assert.rejects(client.sanitizePayload('{"jsonrpc":"2.0"}', { imageHosts: ['*.example.org'], plain: true }), VerificationError);
	await assert.rejects(client.sanitizePayload('plain words', { asText: true }), VerificationError);
	await assert.rejects(client.auditOffice(new TextEncoder().encode('PK\u0003\u0004 a document'), { filename: 'memo.docx', evidenceText: true }), VerificationError);
	await assert.rejects(client.auditWeights(new Uint8Array([0x80, 0x02, 0x7d, 0x71, 0x00, 0x2e]), { filename: 'model.PKL', allowedGlobals: [['collections', 'OrderedDict']], trustedDomains: ['com.example'] }), VerificationError);
	const jobs = submitted(seen).map((request) => request.json);
	assert.deepEqual(jobs.map((job) => [job.models[0], job.output, job.media_kind]), [
		['agent-payload-cdr', 'both', 'document'],
		['agent-payload-cdr', 'both', 'document'],
		['office-forensics', 'json', 'document'],
		['agent-payload-cdr', 'json', 'document']
	]);
	assert.deepEqual(jobs.map((job) => job.model_options), [
		{ 'agent-payload-cdr': { image_hosts: ['*.example.org'], input: 'payload', plain: true } },
		{ 'agent-payload-cdr': { input: 'text' } },
		{ 'office-forensics': { evidence_text: true } },
		{ 'agent-payload-cdr': { allowed_globals: [['collections', 'OrderedDict']], extension: 'pkl', input: 'artifact', trusted_domains: ['com.example'] } }
	]);
	const uploads = seen.filter((request) => request.method === 'POST' && request.path === '/v1/uploads').map((request) => JSON.parse(new TextDecoder().decode(request.body)));
	assert.deepEqual(uploads.map((upload) => [upload.filename, upload.content_type]), [
		['payload.json', 'application/json'],
		['payload.txt', 'text/plain; charset=utf-8'],
		['memo.docx', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'],
		['model.PKL', 'application/octet-stream']
	]);
	// What a check cannot send is said before anything is.
	const before = seen.length;
	for (const [call, problem] of [
		[() => client.redactPdf(PDF, { rules: 'us_ssn' }), /rules/],
		[() => client.redactPdf(PDF, { terms: [''] }), /terms/],
		[() => client.redactPdf(PDF, { fill: 'red' }), /fill/],
		[() => client.redactPdf(PDF, { regions: [{ page: 0, bbox_pt: [0, 0, 1, 1] }] }), /page/],
		[() => client.redactPdf(PDF, { regions: [{ page: 1, bbox_pt: [0, 0, 1] }] }), /bbox_pt/],
		[() => client.redactPdf(PDF, { regions: [{ page: 1, bbox_pt: [0, 0, Number.NaN, 1] }] }), /bbox_pt/],
		[() => client.redactPdf(PDF, { regions: [{ page: 1, bbox_pt: [0, 0, 1, 1], exemptoin: '(b)(6)' }] }), /no exemptoin/],
		[() => client.sanitizePayload('x', { toolPin: [] }), /toolPin/],
		[() => client.sanitizePayload('x', { imageHosts: 'a.example' }), /imageHosts/],
		[() => client.auditWeights(PDF, { extension: 'safe.tensors' }), /extension/],
		[() => client.auditWeights(PDF, { allowedGlobals: [['os']] }), /allowedGlobals/],
		[() => client.auditPdf(new Uint8Array(0)), /empty/]
	]) {
		await assert.rejects(call(), (error) => error instanceof ValidationError && problem.test(error.message), String(problem));
	}
	assert.equal(seen.length, before);
});

/** A self-hosted server on a Unix socket that answers each POST with the engine's recorded answer for its pack. */
async function selfHosted(t, how = {}) {
	const folder = mkdtempSync(join(tmpdir(), 'mfc'));
	const path = join(folder, 'mf.sock');
	const seen = [];
	const server = createServer((request, response) => {
		const chunks = [];
		request.on('data', (chunk) => chunks.push(chunk));
		request.on('end', () => {
			const model = new URL(request.url, 'http://localhost').searchParams.get('models');
			seen.push({
				url: request.url,
				accept: request.headers.accept,
				options: request.headers['x-mf-model-options'],
				body: Buffer.concat(chunks),
				length: request.headers['content-length'],
				chunked: request.headers['transfer-encoding']
			});
			const key = RECORDED[model];
			const parts = (request.headers.accept ?? '').startsWith('multipart/form-data');
			const entry = ANSWERS[parts ? key : model === 'doc-redact' ? 'doc-redact-json' : key];
			let body = read(entry.body);
			if (how.strip) body = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(body).toString()), custody: null }));
			response.writeHead(200, { 'content-type': how.strip ? 'application/json' : entry.content_type, 'content-length': String(body.length) });
			response.end(body);
		});
	});
	await new Promise((resolve) => server.listen(path, resolve));
	t.after(() => {
		server.close();
		rmSync(folder, { recursive: true, force: true });
	});
	return { client: MilliframeClient.fromLocalServer(undefined, { unixSocket: path }), seen };
}

test('the checks on a self-hosted server: the event at once, the payload in parts, all held by analyze()', async (t) => {
	const { client, seen } = await selfHosted(t);
	const audit = await client.auditPdf(PDF);
	assert.equal(audit.event.fused_verdict, 'ok');
	assert.equal(audit.job, undefined);
	const redaction = await client.redactPdf(PDF);
	assert.equal(redaction.payload.name, 'redacted_pdf');
	assert.deepEqual(seen.map((request) => [request.url, request.accept.startsWith('multipart/form-data')]), [
		['/v1/analyze?models=doc-forensics', false],
		['/v1/analyze?models=doc-redact', true]
	]);
	const sanitized = await client.sanitizePayload(MESSAGE).catch((error) => error);
	assert.ok(sanitized instanceof VerificationError && sanitized.codes.includes('request_mismatch'), 'the recorded run had no options; the check asks for input payload');
	assert.equal(seen.at(-1).options, '{"agent-payload-cdr":{"input":"payload"}}');
	await assert.rejects(client.auditPdf(PDF, { waitTimeoutMs: 1000 }), /say how a Cloud job is waited for; a self-hosted server answers within the call/);
	const stripped = await selfHosted(t, { strip: true });
	await assert.rejects(stripped.client.auditPdf(PDF), (error) => error instanceof VerificationError && error.codes.includes('receipt_missing'));
});

test('a Blob checked on a self-hosted server goes out as it is read, its length stated, and is held by its digest', async (t) => {
	const { client, seen } = await selfHosted(t);
	assert.equal((await client.auditPdf(new Unread([PDF]))).event.fused_verdict, 'ok');
	assert.equal((await client.redactPdf(new Unread([PDF]))).payload.name, 'redacted_pdf');
	const changed = await client.auditPdf(new Unread([PDF.subarray(0, PDF.length - 1)])).catch((error) => error);
	assert.ok(changed instanceof VerificationError && changed.codes.includes('input_mismatch'), String(changed));
	assert.deepEqual(
		seen.slice(0, 2).map((request) => [sha256(request.body), request.length, request.chunked]),
		[[sha256(PDF), String(PDF.length), undefined], [sha256(PDF), String(PDF.length), undefined]]
	);
});

test('fromEnv: the one place the environment says files go, and never two', () => {
	const cloud = MilliframeClient.fromEnv({ MILLIFRAME_API_KEY: ' mf_live_key ' });
	assert.deepEqual([cloud.runtime, cloud.baseUrl], ['cloud', 'https://api.milliframe.com']);
	assert.equal(MilliframeClient.fromEnv({ MILLIFRAME_API_KEY: 'k', MILLIFRAME_BASE_URL: 'https://staging.example.invalid/' }).baseUrl, 'https://staging.example.invalid');
	const socket = MilliframeClient.fromEnv({ MILLIFRAME_UNIX_SOCKET: '/run/mf/mf.sock' });
	assert.deepEqual([socket.runtime, socket.unixSocket, socket.baseUrl], ['self_hosted', '/run/mf/mf.sock', 'http://localhost']);
	const tcp = MilliframeClient.fromEnv({ MILLIFRAME_SERVER_URL: 'http://127.0.0.1:9090' }, { timeoutMs: 5000 });
	assert.deepEqual([tcp.runtime, tcp.baseUrl, tcp.timeoutMs], ['self_hosted', 'http://127.0.0.1:9090', 5000]);
	assert.throws(() => MilliframeClient.fromEnv({ MILLIFRAME_API_KEY: 'k', MILLIFRAME_UNIX_SOCKET: '/s' }), /MILLIFRAME_UNIX_SOCKET and MILLIFRAME_API_KEY are both set/);
	assert.throws(() => MilliframeClient.fromEnv({ MILLIFRAME_API_KEY: '  ' }), /Say where files go/);
	assert.throws(() => MilliframeClient.fromEnv({ MILLIFRAME_CLI: 'mf' }), (error) => error instanceof ValidationError && /Python SDK runs/.test(error.message));
});
