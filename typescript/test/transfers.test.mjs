// A transfer may take longer than a request may wait for its answer, a file goes out and comes in a piece at a time,
// and a Cloud call drops no setting in silence. Loopback only: the storage stand-ins below answer slowly on purpose, or
// hand a download over whole, cut short, or wrong.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, openAsBlob, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { MilliframeClient, MilliframeError, ValidationError, VerificationError, computeCustodyDigest, computeParamsSha256 } from '../dist/index.js';

const sha256 = (bytes) => `sha256:${createHash('sha256').update(bytes).digest('hex')}`;

// The request timeout is the Python twin's (0.8 s): wide enough for a loaded machine's loopback, and well short of how
// long the storage stand-in takes, so each transfer still outlasts it.
const SLOW_MS = 2000;
const REQUEST_TIMEOUT_MS = 800;

function listen(handler) {
	return new Promise((resolve) => {
		const server = createServer(handler);
		server.listen(0, '127.0.0.1', () => resolve({ server, url: `http://127.0.0.1:${server.address().port}` }));
	});
}

test('an upload and a download that outlast timeoutMs still finish; transferTimeoutMs is their own limit', async () => {
	let stored = 0;
	const body = new Uint8Array(256 * 1024).fill(7);
	const storage = await listen((request, response) => {
		if (request.method === 'PUT') {
			request.on('data', (chunk) => (stored += chunk.length));
			request.on('end', () => setTimeout(() => response.writeHead(200).end(), SLOW_MS));
			return;
		}
		// A download whose body arrives in two halves, the second after the request timeout.
		response.writeHead(200, { 'content-length': String(body.length) });
		response.write(body.subarray(0, body.length / 2));
		setTimeout(() => response.end(body.subarray(body.length / 2)), SLOW_MS);
	});
	const api = await listen((request, response) => {
		let text = '';
		request.on('data', (chunk) => (text += chunk));
		request.on('end', () => {
			const sent = JSON.parse(text);
			response.writeHead(201, { 'content-type': 'application/json' });
			response.end(
				JSON.stringify({
					upload_id: 'upl_01SLOWUPLOAD1',
					upload_url: `${storage.url}/bucket/clip.mp4?sig=abc`,
					upload_method: 'PUT',
					upload_headers: { 'Content-Length': String(sent.size_bytes), 'Content-Type': 'video/mp4' },
					upload_expires_in_sec: 900,
					source_uri: 'r2://scratch/org/uploads/clip.mp4'
				})
			);
		});
	});
	try {
		const client = new MilliframeClient({ apiKey: 'test-key', baseUrl: api.url, timeoutMs: REQUEST_TIMEOUT_MS, maxRetries: 0 });
		assert.equal(client.transferTimeoutMs, null);
		const target = await client.uploadBytes(body, { filename: 'clip.mp4', contentType: 'video/mp4' });
		assert.equal(target.source_uri, 'r2://scratch/org/uploads/clip.mp4');
		assert.equal(stored, body.length);
		const got = await client.downloadOutput(`${storage.url}/bucket/out.mp4`, { verifyDigest: false });
		assert.equal(got.length, body.length);

		const capped = new MilliframeClient({ apiKey: 'test-key', baseUrl: api.url, transferTimeoutMs: REQUEST_TIMEOUT_MS, maxRetries: 0 });
		await assert.rejects(capped.uploadBytes(body, { filename: 'clip.mp4', contentType: 'video/mp4' }), MilliframeError);
		await assert.rejects(
			capped.downloadOutput(`${storage.url}/bucket/out.mp4`, { verifyDigest: false }),
			(error) => error instanceof MilliframeError,
			'a download cut off mid-body is a MilliframeError like every other failure'
		);
		assert.throws(() => new MilliframeClient({ apiKey: 'k', transferTimeoutMs: 0 }), ValidationError);
	} finally {
		api.server.closeAllConnections();
		storage.server.closeAllConnections();
		api.server.close();
		storage.server.close();
	}
});

test('the Cloud refuses a self-hosted setting before anything is sent', async () => {
	let asked = 0;
	const api = await listen((_request, response) => {
		asked += 1;
		response.writeHead(500).end();
	});
	try {
		const client = new MilliframeClient({ apiKey: 'test-key', baseUrl: api.url, maxRetries: 0 });
		for (const setting of [{ mode: 'shadow' }, { sessionId: 's-1' }]) {
			await assert.rejects(
				client.analyze({ data: new Uint8Array([1, 2, 3]), filename: 'clip.mp4', model: 'pii-video', ...setting }),
				(error) => error instanceof ValidationError && /self-hosted/.test(error.message)
			);
		}
		assert.equal(asked, 0);
	} finally {
		api.server.close();
	}
});

/** A Blob that refuses to be read whole: what a client sends of it, it reads as a stream, as fetch sends one. */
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

test('a file opened as a Blob (fs.openAsBlob) is uploaded as it is read from disk, its length stated', async (t) => {
	const folder = mkdtempSync(join(tmpdir(), 'mft'));
	t.after(() => rmSync(folder, { recursive: true, force: true }));
	const path = join(folder, 'clip.mp4');
	const hash = createHash('sha256');
	const blocks = [];
	for (let index = 0; index < 24; index += 1) {
		const block = Buffer.alloc(1024 * 1024, index + 1);
		hash.update(block);
		blocks.push(block);
	}
	writeFileSync(path, Buffer.concat(blocks));
	blocks.length = 0;
	const digest = `sha256:${hash.digest('hex')}`;
	let stored = null;
	const storage = await listen((request, response) => {
		const incoming = createHash('sha256');
		let count = 0;
		request.on('data', (chunk) => {
			incoming.update(chunk);
			count += chunk.length;
		});
		request.on('end', () => {
			stored = { count, digest: `sha256:${incoming.digest('hex')}`, length: request.headers['content-length'], chunked: request.headers['transfer-encoding'] };
			response.writeHead(200).end();
		});
	});
	const api = await listen((request, response) => {
		let text = '';
		request.on('data', (chunk) => (text += chunk));
		request.on('end', () => {
			const sent = JSON.parse(text);
			response.writeHead(201, { 'content-type': 'application/json' });
			response.end(
				JSON.stringify({
					upload_id: 'upl_01FILEUPLOAD01',
					upload_url: `${storage.url}/bucket/clip.mp4?sig=abc`,
					upload_method: 'PUT',
					upload_headers: { 'Content-Length': String(sent.size_bytes), 'Content-Type': 'video/mp4' },
					upload_expires_in_sec: 900,
					source_uri: 'r2://scratch/org/uploads/clip.mp4'
				})
			);
		});
	});
	t.after(() => {
		api.server.close();
		storage.server.close();
	});
	const client = new MilliframeClient({ apiKey: 'test-key', baseUrl: api.url, maxRetries: 0 });
	const target = await client.uploadBytes(new Unread([await openAsBlob(path)]), { filename: 'clip.mp4', contentType: 'video/mp4' });
	assert.equal(target.source_uri, 'r2://scratch/org/uploads/clip.mp4');
	assert.deepEqual(stored, { count: 24 * 1024 * 1024, digest, length: String(24 * 1024 * 1024), chunked: undefined });
});

const GOOD = new TextEncoder().encode('the redacted clip, every byte of it. '.repeat(4096));
const WRONG = Uint8Array.from(GOOD, (byte, index) => (index === GOOD.length - 1 ? 63 : byte));
const ARTIFACT = 'https://storage.example.invalid/out/clip.mp4';

/** A completed Cloud job whose receipt holds and binds its media output to `digest`. */
async function jobBinding(digest) {
	const custody = {
		input_sha256: sha256(new TextEncoder().encode('the clip that was sent')),
		output_sha256: digest,
		outputs_sha256: { events_jsonl: sha256(new TextEncoder().encode('{"event":1}\n')), output_media: digest },
		bundle_sha256s: { 'pii-video': `sha256:${'a'.repeat(64)}` },
		pipeline_sha256s: { 'pii-video': `sha256:${'b'.repeat(64)}` },
		params_sha256: await computeParamsSha256({ models: ['pii-video'], output: 'both', mode: 'enforce' }),
		signer_kind: 'milliframe_cloud_sig',
		signing_key_id: 'rcpt-key-test-0001',
		signature: `${'A'.repeat(86)}==`,
		signed_at_utc: '2026-12-01T00:00:01Z'
	};
	custody.digest_sha256 = await computeCustodyDigest(custody);
	return {
		schema_version: '1.0.0',
		job_id: 'job_0000000000000001',
		status: 'completed',
		delivery_mode: 'cloud_batch',
		source_uri: 'r2://scratch/org/clip.mp4',
		media_kind: 'video',
		models: ['pii-video'],
		model_options: null,
		output: 'both',
		chunk_sec: null,
		output_ttl_sec: 3600,
		created_at_utc: '2026-12-01T00:00:00Z',
		completed_at_utc: '2026-12-01T00:00:01Z',
		artifacts: { output_media_url: ARTIFACT, events_jsonl_url: `${ARTIFACT}.events`, audit_certificate_url: `${ARTIFACT}.receipt` },
		custody
	};
}

/** A store that answers each download with `body` in pieces, and where `cut` says so, stops before its end. */
function storeOf(body, { cut = false } = {}) {
	const asked = [];
	const fetchImpl = async (input) => {
		asked.push(String(input));
		const stream = new ReadableStream({
			start(controller) {
				for (let at = 0; at < body.length; at += 4096) {
					if (cut && at >= body.length / 2) {
						controller.error(new TypeError('terminated: other side closed'));
						return;
					}
					controller.enqueue(body.slice(at, at + 4096));
				}
				controller.close();
			}
		});
		return new Response(stream, { status: 200, headers: { 'content-length': String(body.length) } });
	};
	return { asked, client: new MilliframeClient({ apiKey: 'test-key', fetch: fetchImpl, maxRetries: 0 }) };
}

const leftovers = (folder) => readdirSync(folder).filter((name) => name.endsWith('.part'));

test('downloadOutput to a file writes it a piece at a time and names it only once its digest holds', async (t) => {
	const folder = mkdtempSync(join(tmpdir(), 'mfd'));
	t.after(() => rmSync(folder, { recursive: true, force: true }));
	const job = await jobBinding(sha256(GOOD));
	const target = join(folder, 'nested', 'redacted.mp4');
	const { client, asked } = storeOf(GOOD);
	assert.equal(await client.downloadOutput(job, { destination: target }), target);
	assert.deepEqual(readFileSync(target), Buffer.from(GOOD));
	assert.deepEqual([asked, leftovers(join(folder, 'nested'))], [[ARTIFACT], []]);
	// Without a destination, the bytes, as before.
	assert.deepEqual(await client.downloadOutput(job), GOOD);
	await assert.rejects(client.downloadOutput(job, { destination: '' }), ValidationError);
	assert.equal(asked.length, 2, 'a destination that names no file sends nothing');
});

test('a download to a file that fails its digest or stops half way leaves nothing behind', async (t) => {
	const folder = mkdtempSync(join(tmpdir(), 'mfd'));
	t.after(() => rmSync(folder, { recursive: true, force: true }));
	const job = await jobBinding(sha256(GOOD));
	const target = join(folder, 'redacted.mp4');
	for (const [name, store, expected] of [
		['wrong bytes', storeOf(WRONG), (error) => error instanceof VerificationError && error.codes.includes('output_mismatch')],
		['cut short', storeOf(GOOD, { cut: true }), (error) => error instanceof MilliframeError && !(error instanceof VerificationError) && /could not be read to its end/.test(error.message)]
	]) {
		for (const before of [null, 'what was there']) {
			if (before !== null) writeFileSync(target, before);
			await assert.rejects(store.client.downloadOutput(job, { destination: target }), expected, `${name}, ${before}`);
			assert.equal(before === null ? readdirSync(folder).includes('redacted.mp4') : readFileSync(target, 'utf8'), before === null ? false : before, `${name}: what was there is left as it was`);
			assert.deepEqual(leftovers(folder), [], `${name}: nothing left behind`);
		}
		rmSync(target, { force: true });
	}
	// verifyDigest: false hands over bytes that do not match, to be looked at: said, never silent.
	assert.equal(await storeOf(WRONG).client.downloadOutput(job, { destination: target, verifyDigest: false }), target);
	assert.deepEqual(readFileSync(target), Buffer.from(WRONG));
	// The job's audit certificate is held to its own receipt, read back from the file it was written to.
	const receipt = new TextEncoder().encode(JSON.stringify(job.custody));
	const certificate = join(folder, 'receipt.json');
	assert.equal(await storeOf(receipt).client.downloadOutput(job, { artifact: 'audit_certificate', destination: certificate }), certificate);
	const other = new TextEncoder().encode(JSON.stringify({ ...job.custody, input_sha256: sha256(WRONG) }));
	await assert.rejects(storeOf(other).client.downloadOutput(job, { artifact: 'audit_certificate', destination: join(folder, 'other.json') }), VerificationError);
	assert.deepEqual([readdirSync(folder).includes('other.json'), leftovers(folder)], [false, []]);
});
