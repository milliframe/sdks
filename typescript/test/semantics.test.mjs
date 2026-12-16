// The fail-closed checks: what an answer says, the receipt before any download, the digest before any byte. Each check
// is proved on its own, beside an answer that passes, with a stand-in fetch that fails the test if a request is sent
// where none may be.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import * as sdk from '../dist/index.js';
import {
	MilliframeClient,
	MilliframeError,
	PaymentRequiredError,
	ProblemCode,
	RateLimitError,
	RESERVED_KEY_PREFIXES,
	ValidationError,
	VerificationError,
	computeCustodyDigest,
	computeEventResultSha256,
	computeParamsSha256,
	semanticProblems,
	sha256Bytes,
	verifyCustodyDigest
} from '../dist/index.js';

const encoder = new TextEncoder();
const BASE = 'https://api.example.invalid';
const STORAGE = 'https://storage.example.invalid';
const SIGNATURE = `${'A'.repeat(86)}==`;
const INPUT = encoder.encode('%PDF-1.7 the source, with what must not leave it');
const REDACTED = encoder.encode('%PDF-1.7 the redacted document');

async function receipt({
	inputBytes = INPUT,
	outputs = null,
	outputSha256 = null,
	models = ['doc-redact'],
	modelOptions = undefined,
	output = 'both',
	mode = 'enforce',
	signer = 'none',
	keyId = null
} = {}) {
	const signed = signer !== 'none';
	const body = {
		input_sha256: await sha256Bytes(inputBytes),
		output_sha256: outputSha256,
		outputs_sha256: outputs,
		bundle_sha256s: Object.fromEntries(models.map((model) => [model, `sha256:${'a'.repeat(64)}`])),
		pipeline_sha256s: Object.fromEntries(models.map((model) => [model, `sha256:${'b'.repeat(64)}`])),
		params_sha256: await computeParamsSha256({ models, modelOptions, output, mode }),
		signer_kind: signer,
		signing_key_id: signed ? keyId : null,
		signature: signed ? SIGNATURE : null,
		signed_at_utc: signed ? '2026-12-01T00:00:01Z' : null
	};
	body.digest_sha256 = await computeCustodyDigest(body);
	return body;
}

/** An event of doc-redact whose receipt binds its own result: a redaction by default. */
async function event({
	ok = false,
	verdict = 'flag_segment',
	action = 'release_redacted_document',
	bound = undefined,
	delivery = 'self_hosted_container',
	signer = 'none',
	keyId = null,
	versions = undefined,
	output = 'json'
} = {}) {
	const doc = {
		schema_version: '1.0.0',
		session_id: 'ses_semantics_0001',
		delivery_mode: delivery,
		mode: 'enforce',
		runtime_ms: 3,
		engine_bundle: 'milliframe-engine 0.2.0',
		engine_bundle_hash: `sha256:${'e'.repeat(64)}`,
		model_versions: versions ?? { 'doc-redact': '2026.12.0' },
		models: { 'doc-redact': { verdict: { flag_segment: 'redacted', ok: 'sanitized', review: 'review' }[verdict] ?? 'refused' } },
		ok,
		fused_verdict: verdict,
		recommended_action: action,
		reason_codes: [],
		unavailable_modalities: []
	};
	const named = bound ?? { redacted_pdf: await sha256Bytes(REDACTED) };
	doc.custody = await receipt({ outputs: { result: await computeEventResultSha256(doc), ...named }, output, signer, keyId });
	return doc;
}

const codes = (document) => new Set(semanticProblems(document).map((problem) => problem.code));

/** A completed doc-redact Cloud job whose receipt holds: signed by the Cloud, binding the job's own request. */
async function cloudJob({
	status = 'completed',
	artifacts = undefined,
	bound = undefined,
	signer = 'milliframe_cloud_sig',
	keyId = 'rcpt-key-test-0001',
	modelOptions = null,
	delivery = 'cloud_batch'
} = {}) {
	const outputs = bound ?? { events_jsonl: await sha256Bytes(encoder.encode('{"event":1}\n')), redacted_pdf: await sha256Bytes(REDACTED) };
	return {
		schema_version: '1.0.0',
		job_id: 'job_0000000000000001',
		status,
		delivery_mode: delivery,
		source_uri: 'r2://scratch/org/input.pdf',
		media_kind: 'document',
		models: ['doc-redact'],
		model_options: modelOptions,
		output: 'both',
		chunk_sec: null,
		output_ttl_sec: 3600,
		created_at_utc: '2026-12-01T00:00:00Z',
		completed_at_utc: '2026-12-01T00:00:01Z',
		artifacts: artifacts ?? {
			structured_urls: { redacted_pdf: `${STORAGE}/redacted.pdf` },
			events_jsonl_url: `${STORAGE}/events.jsonl`,
			audit_certificate_url: `${BASE}/v1/jobs/job_0000000000000001/receipt`
		},
		custody: await receipt({ outputs, modelOptions: modelOptions ?? undefined, signer, keyId: signer !== 'none' ? keyId : null })
	};
}

/** A transport that fails the test at the first request it is asked to send, and counts the attempts. */
function noRequest() {
	const sent = [];
	const fetch = async (url) => {
		sent.push(String(url));
		assert.fail(`no HTTP request may be sent (${url})`);
	};
	return { sent, fetch };
}

const cloud = (fetch) => new MilliframeClient({ apiKey: 'test-key', baseUrl: BASE, maxRetries: 0, fetch });

test('check 1: ok is true exactly when fused_verdict is ok', async () => {
	for (const verdict of ['flag_segment', 'block', 'review']) {
		assert.ok(codes(await event({ ok: true, verdict, action: null, bound: {} })).has(ProblemCode.OK_CONTRADICTS_VERDICT), verdict);
	}
	assert.ok(codes(await event({ ok: false, verdict: 'ok', action: null, bound: {} })).has(ProblemCode.OK_CONTRADICTS_VERDICT));
	assert.ok(codes(await event({ ok: 'true', verdict: 'ok', action: null, bound: {} })).has(ProblemCode.OK_CONTRADICTS_VERDICT));
	// ok: false is no failure by itself: a transformation and a refusal both carry it.
	assert.deepEqual(codes(await event()), new Set());
	assert.deepEqual(codes(await event({ verdict: 'block', action: 'do_not_release', bound: {} })), new Set());
	// verifyCustodyDigest refuses the contradiction with every digest holding.
	const check = await verifyCustodyDigest(await event({ ok: true }), { inputBytes: INPUT, outputs: { redacted_pdf: REDACTED } });
	assert.equal(check.ok, false);
	assert.deepEqual(check.codes, [ProblemCode.OK_CONTRADICTS_VERDICT]);
	assert.ok(Object.values(check.checkedFiles).every(Boolean));
});

test('check 2: a refusal binds no output, names no file and recommends no release', async () => {
	assert.ok(codes(await event({ verdict: 'block', action: 'do_not_release' })).has(ProblemCode.REFUSAL_BINDS_OUTPUT));
	const withSha = await event({ verdict: 'block', action: 'do_not_release', bound: {} });
	withSha.custody.output_sha256 = await sha256Bytes(REDACTED);
	assert.ok(codes(withSha).has(ProblemCode.REFUSAL_BINDS_OUTPUT));
	const withUrl = await event({ verdict: 'block', action: 'do_not_release', bound: {} });
	withUrl.artifacts = { output_media_url: `${STORAGE}/out.pdf` };
	assert.ok(codes(withUrl).has(ProblemCode.REFUSAL_BINDS_OUTPUT));
	for (const action of ['release_document', 'release_redacted_document', 'forward_sanitized_payload', 'release']) {
		assert.ok(codes(await event({ verdict: 'block', action, bound: {} })).has(ProblemCode.REFUSAL_RELEASE_ACTION), action);
	}
	for (const action of ['do_not_release', 'quarantine_artifact', 'route_to_human_reviewer', null]) {
		assert.deepEqual(codes(await event({ verdict: 'block', action, bound: {} })), new Set(), String(action));
	}
	assert.ok(codes(await cloudJob({ status: 'failed' })).has(ProblemCode.REFUSAL_BINDS_OUTPUT));
	const clean = await cloudJob({ status: 'failed', artifacts: {}, bound: { events_jsonl: await sha256Bytes(encoder.encode('{}')) } });
	assert.ok(!codes(clean).has(ProblemCode.REFUSAL_BINDS_OUTPUT));
});

test('check 5 (record): a transformed answer binds no output under the input digest', async () => {
	assert.ok(codes(await event({ bound: { redacted_pdf: await sha256Bytes(INPUT) } })).has(ProblemCode.INPUT_AS_OUTPUT));
	for (const [verdict, action] of [
		['flag_segment', 'release_redacted_document'],
		['review', 'route_to_human_reviewer'],
		['block', 'do_not_release'],
		['fail_open_timeout', null]
	]) {
		const echoed = await event({ verdict, action, bound: { redacted_pdf: await sha256Bytes(INPUT) } });
		assert.ok(codes(echoed).has(ProblemCode.INPUT_AS_OUTPUT), verdict);
		const check = await verifyCustodyDigest(echoed, { inputBytes: INPUT, outputs: { redacted_pdf: INPUT } });
		assert.ok(check.codes.includes(ProblemCode.INPUT_AS_OUTPUT), verdict);
	}
	const unread = await event({ bound: { redacted_pdf: await sha256Bytes(INPUT) } });
	unread.fused_verdict = null; // a verdict that is not 'ok' is no clean pass-through
	assert.ok(codes(unread).has(ProblemCode.INPUT_AS_OUTPUT));
	// A job states no verdict of its own: it stays strict.
	const job = await cloudJob({ bound: { events_jsonl: await sha256Bytes(encoder.encode('{}')), redacted_pdf: await sha256Bytes(INPUT) } });
	assert.ok(codes(job).has(ProblemCode.INPUT_AS_OUTPUT));
});

test('check 5 (record): a clean pass-through may hand its input on, held to its digest', async () => {
	const passed = await event({ ok: true, verdict: 'ok', action: 'release_rewritten_document', bound: { redacted_pdf: await sha256Bytes(INPUT) } });
	assert.equal(passed.custody.outputs_sha256.redacted_pdf, passed.custody.input_sha256);
	assert.deepEqual(codes(passed), new Set());
	const check = await verifyCustodyDigest(passed, { inputBytes: INPUT, outputs: { redacted_pdf: INPUT } });
	assert.equal(check.ok, true, check.problems.join('; '));
	assert.equal(check.checkedFiles['output:redacted_pdf'], true);
	const changed = await verifyCustodyDigest(passed, { inputBytes: INPUT, outputs: { redacted_pdf: encoder.encode('changed') } });
	assert.deepEqual(changed.codes, [ProblemCode.OUTPUT_MISMATCH]);
});

test('a job alone is held strictly, and beside the event its receipt binds, that event decides', async () => {
	const EVENTS = encoder.encode('{"event":1}\n');
	const jobAndEvent = async (verdict, action) => {
		const answer = await event({ ok: verdict === 'ok', verdict, action, bound: { redacted_pdf: await sha256Bytes(INPUT) } });
		const job = await cloudJob({
			bound: { events_jsonl: await sha256Bytes(EVENTS), result: answer.custody.outputs_sha256.result, redacted_pdf: await sha256Bytes(INPUT) }
		});
		return { job, answer };
	};
	const { job, answer: clean } = await jobAndEvent('ok', 'release_rewritten_document');
	assert.ok((await verifyCustodyDigest(job)).codes.includes(ProblemCode.INPUT_AS_OUTPUT));
	const held = await verifyCustodyDigest(job, { event: clean, outputs: { redacted_pdf: INPUT } });
	assert.equal(held.ok, true, held.problems.join('; '));
	assert.equal(held.checkedFiles.result, true);
	const { job: flaggedJob, answer: flagged } = await jobAndEvent('flag_segment', 'release_redacted_document');
	assert.ok((await verifyCustodyDigest(flaggedJob, { event: flagged })).codes.includes(ProblemCode.INPUT_AS_OUTPUT));
	const stranger = { ...clean, recommended_action: 'release_document' }; // another answer than the one the receipt binds
	const strangerCodes = (await verifyCustodyDigest(job, { event: stranger })).codes;
	assert.ok(strangerCodes.includes(ProblemCode.INPUT_AS_OUTPUT) && strangerCodes.includes(ProblemCode.RESULT_MISMATCH), String(strangerCodes));
	// Another output's echo does not keep the job's own record from being read; the echoed artifact stays refused.
	const sent = [];
	const reading = cloud(async (url) => {
		sent.push(String(url));
		return new Response(EVENTS);
	});
	assert.deepEqual(await reading.downloadOutput(job, { artifact: 'events_jsonl' }), EVENTS);
	assert.deepEqual(sent, [`${STORAGE}/events.jsonl`]);
	await refusedBeforeAnyRequest(job, ProblemCode.INPUT_AS_OUTPUT);
});

test('check 6: rel-key- is a reserved family, and the Cloud signing boundary holds', async () => {
	assert.deepEqual([...RESERVED_KEY_PREFIXES].sort(), ['lic-key-', 'mfpack-key-', 'rcpt-key-', 'rel-key-']);
	for (const prefix of ['rel-key-', 'lic-key-', 'rcpt-key-', 'mfpack-key-']) {
		const stated = await receipt({ outputs: { result: `sha256:${'f'.repeat(64)}` }, signer: 'customer_sig', keyId: `${prefix}selftest` });
		const check = await verifyCustodyDigest(stated);
		assert.equal(check.ok, false, prefix);
		assert.deepEqual(check.codes, [ProblemCode.KEY_FAMILY], prefix);
	}
	const own = await receipt({ outputs: { result: `sha256:${'f'.repeat(64)}` }, signer: 'customer_sig', keyId: 'customer-own-key-01' });
	assert.equal((await verifyCustodyDigest(own)).ok, true);
	const cloudOutside = await receipt({ outputs: { result: `sha256:${'f'.repeat(64)}` }, signer: 'milliframe_cloud_sig', keyId: 'receipt-key-2026' });
	assert.deepEqual((await verifyCustodyDigest(cloudOutside)).codes, [ProblemCode.KEY_FAMILY]);
	assert.ok(codes(await cloudJob({ signer: 'none' })).has(ProblemCode.SIGNER_BOUNDARY));
	assert.ok(codes(await cloudJob({ delivery: 'self_hosted_container' })).has(ProblemCode.SIGNER_BOUNDARY));
	assert.ok(codes(await event({ signer: 'milliframe_cloud_sig', keyId: 'rcpt-key-test-0001' })).has(ProblemCode.SIGNER_BOUNDARY));
	assert.ok(codes(await event({ versions: { 'doc-redact': '2026.12.0', 'pii-audio': '2026.12.0' } })).has(ProblemCode.VERSIONS_MISMATCH));
	assert.ok(codes(await cloudJob({ modelOptions: { 'doc-forensics': {} } })).has(ProblemCode.OPTIONS_FOR_ABSENT_PACK));
	const unbound = await event();
	delete unbound.custody.outputs_sha256.result;
	assert.ok(codes(unbound).has(ProblemCode.RESULT_UNBOUND));
});

function parts(doc, ...payloads) {
	const lines = ['--part', 'Content-Disposition: form-data; name="event"', 'Content-Type: application/json', '', JSON.stringify(doc)];
	const chunks = [encoder.encode(lines.join('\r\n'))];
	for (const [name, bytes] of payloads) {
		chunks.push(encoder.encode(['', '--part', `Content-Disposition: form-data; name="${name}"; filename="${name}.pdf"`, 'Content-Type: application/pdf', '', ''].join('\r\n')));
		chunks.push(bytes);
	}
	chunks.push(encoder.encode('\r\n--part--\r\n'));
	return new Blob(chunks);
}

async function analyze(doc, payloads = [], payload = true) {
	const body = payload ? parts(doc, ...payloads) : JSON.stringify(doc);
	const type = payload ? 'multipart/form-data; boundary=part' : 'application/json';
	const client = MilliframeClient.fromLocalServer('http://127.0.0.1:8080', {
		fetch: async () => new Response(body, { status: 200, headers: { 'content-type': type } })
	});
	return client.analyze({ data: INPUT, filename: 'input.pdf', model: 'doc-redact', payload });
}

/** An event whose receipt binds what a server's answer in parts binds: output both. */
async function partsEvent(options = {}, named = undefined) {
	const doc = await event({ ...options, output: 'both' });
	doc.custody = await receipt({ outputs: { result: await computeEventResultSha256(doc), ...(named ?? { redacted_pdf: await sha256Bytes(REDACTED) }) } });
	return doc;
}

test('analyze: a redaction that holds hands its document over', async () => {
	const result = await analyze(await partsEvent(), [['redacted_pdf', REDACTED]]);
	assert.deepEqual(result.payload.bytes, REDACTED);
	assert.equal(result.event.ok, false);
});

test('analyze: contradictions, refusals with a document, the input as output and changed bytes are refused', async () => {
	const rejects = async (promise, code) =>
		assert.rejects(promise, (err) => err instanceof VerificationError && err.codes.includes(code) && err instanceof MilliframeError);
	await rejects(analyze(await partsEvent({ ok: true }), [['redacted_pdf', REDACTED]]), ProblemCode.OK_CONTRADICTS_VERDICT);
	await rejects(
		analyze(await partsEvent({ verdict: 'block', action: 'do_not_release', bound: {} }), [['redacted_pdf', REDACTED]]),
		ProblemCode.REFUSAL_BINDS_OUTPUT
	);
	for (const [verdict, action] of [['flag_segment', 'release_redacted_document'], ['review', 'route_to_human_reviewer']]) {
		await rejects(analyze(await partsEvent({ verdict, action }, { redacted_pdf: await sha256Bytes(INPUT) }), [['redacted_pdf', INPUT]]), ProblemCode.INPUT_AS_OUTPUT);
	}
	await rejects(analyze(await partsEvent(), [['redacted_pdf', encoder.encode('changed')]]), ProblemCode.OUTPUT_MISMATCH);
});

test('analyze: a clean pass-through hands its input back, held to its digest', async () => {
	const passThrough = { ok: true, verdict: 'ok', action: 'release_rewritten_document' };
	const result = await analyze(await partsEvent(passThrough, { redacted_pdf: await sha256Bytes(INPUT) }), [['redacted_pdf', INPUT]]);
	assert.equal(result.event.ok, true);
	assert.equal(result.payload.name, 'redacted_pdf');
	assert.deepEqual(result.payload.bytes, INPUT);
	await assert.rejects(
		analyze(await partsEvent(passThrough, { redacted_pdf: await sha256Bytes(INPUT) }), [['redacted_pdf', encoder.encode('changed')]]),
		(err) => err instanceof VerificationError && err.codes.includes(ProblemCode.OUTPUT_MISMATCH)
	);
});

test('analyze: a plain answer is held to what it says and to its receipt', async () => {
	const contradiction = await event({ ok: true, verdict: 'block', action: 'release_document', bound: {} });
	contradiction.custody = null;
	await assert.rejects(analyze(contradiction, [], false), (err) => {
		assert.ok(err instanceof VerificationError);
		assert.ok(err.codes.includes(ProblemCode.OK_CONTRADICTS_VERDICT));
		assert.ok(err.codes.includes(ProblemCode.REFUSAL_RELEASE_ACTION));
		return true;
	});
	const plain = await event({ bound: {} });
	assert.equal((await analyze(plain, [], false)).ok, false);
	plain.recommended_action = 'release_document'; // changed after the receipt was made
	await assert.rejects(analyze(plain, [], false), (err) => err instanceof VerificationError && err.codes.includes(ProblemCode.RESULT_MISMATCH));
});

async function refusedBeforeAnyRequest(job, code, options = { artifact: 'redacted_pdf' }) {
	const { sent, fetch } = noRequest();
	await assert.rejects(cloud(fetch).downloadOutput(job, options), (err) => {
		assert.ok(err instanceof VerificationError, String(err));
		assert.ok(err.codes.includes(code), `${err.codes} lacks ${code}`);
		return true;
	});
	assert.deepEqual(sent, []);
}

test('checks 3, 4, 5: the receipt is verified before any request is sent', async () => {
	const changed = await cloudJob();
	changed.custody.input_sha256 = await sha256Bytes(encoder.encode('another input'));
	await refusedBeforeAnyRequest(changed, ProblemCode.DIGEST_MISMATCH);
	// verifyDigest: false skips the comparison of bytes, never the receipt.
	await refusedBeforeAnyRequest(changed, ProblemCode.DIGEST_MISMATCH, { artifact: 'redacted_pdf', verifyDigest: false });

	const noReceipt = await cloudJob();
	noReceipt.custody = null;
	await refusedBeforeAnyRequest(noReceipt, ProblemCode.RECEIPT_MISSING);

	const otherRequest = await cloudJob();
	otherRequest.model_options = { 'doc-redact': { deny_terms: ['a term added later'] } };
	await refusedBeforeAnyRequest(otherRequest, ProblemCode.REQUEST_MISMATCH);

	await refusedBeforeAnyRequest(await cloudJob({ signer: 'none' }), ProblemCode.SIGNER_BOUNDARY);
	await refusedBeforeAnyRequest(
		await cloudJob({ delivery: 'self_hosted_container', signer: 'customer_sig', keyId: 'rel-key-selftest' }),
		ProblemCode.KEY_FAMILY
	);
	await refusedBeforeAnyRequest(await cloudJob({ status: 'failed' }), ProblemCode.REFUSAL_BINDS_OUTPUT);
	await refusedBeforeAnyRequest(await cloudJob({ bound: { events_jsonl: await sha256Bytes(encoder.encode('{"event":1}\n')) } }), ProblemCode.OUTPUT_UNBOUND);
	await refusedBeforeAnyRequest(
		await cloudJob({ bound: { events_jsonl: await sha256Bytes(encoder.encode('{}')), redacted_pdf: await sha256Bytes(INPUT) } }),
		ProblemCode.INPUT_AS_OUTPUT
	);
});

test('a job that holds is downloaded once, and bytes that fail their digest are never returned', async () => {
	const job = await cloudJob();
	const sent = [];
	const good = cloud(async (url) => {
		sent.push(String(url));
		return new Response(REDACTED);
	});
	assert.deepEqual(await good.downloadOutput(job, { artifact: 'redacted_pdf' }), REDACTED);
	assert.deepEqual(sent, [`${STORAGE}/redacted.pdf`]);

	const echoing = cloud(async () => new Response(INPUT));
	await assert.rejects(echoing.downloadOutput(job, { artifact: 'redacted_pdf' }), (err) => {
		assert.ok(err instanceof VerificationError);
		assert.deepEqual(err.codes, [ProblemCode.OUTPUT_MISMATCH]);
		return true;
	});
});

test('the audit certificate is held to the job receipt, and a bare URL comes back as it is', async () => {
	const job = await cloudJob();
	const same = encoder.encode(JSON.stringify(job.custody));
	assert.deepEqual(await cloud(async () => new Response(same)).downloadOutput(job, { artifact: 'audit_certificate' }), same);
	const other = { ...job.custody, input_sha256: await sha256Bytes(encoder.encode('another input')) };
	await assert.rejects(
		cloud(async () => new Response(JSON.stringify(other))).downloadOutput(job, { artifact: 'audit_certificate' }),
		(err) => err instanceof VerificationError && err.codes.includes(ProblemCode.OUTPUT_MISMATCH)
	);
	const anything = encoder.encode('anything');
	assert.deepEqual(await cloud(async () => new Response(anything)).downloadOutput(`${STORAGE}/anything`), anything);
});

/** `POST /v1/analyze`'s answer: the job, what pays for it and what it reserves while it runs. */
async function queued(mediaKind, funding, reserved, maxDurationSec) {
	const job = await cloudJob({ status: 'queued', artifacts: {} });
	Object.assign(job, { media_kind: mediaKind, custody: null, completed_at_utc: null });
	const envelope = { job, funding, watermark: funding === 'sandbox', max_duration_sec: maxDurationSec, reserved };
	return Response.json(envelope, { status: 202 });
}

/** A fetch that answers every request with `answer` (a function of the attempt), and records what was sent. */
function answering(answer) {
	const sent = [];
	const fetch = async (url, init) => {
		sent.push({ url: String(url), body: init?.body === undefined ? undefined : JSON.parse(init.body) });
		return answer(sent.length);
	};
	return { sent, fetch };
}

test('the answer says what pays for a job and what it reserves while it runs', async () => {
	let { sent, fetch } = answering(() => queued('video', 'plan', { unit: 'minute', units: 12 }, 720));
	const job = await cloud(fetch).createJob({ sourceUri: 'r2://scratch/org/clip.mp4', model: 'pii-video@2026.12', maxDurationSec: 720 });
	assert.deepEqual(sent[0].body, {
		models: ['pii-video'],
		model_versions: { 'pii-video': '2026.12' },
		media_kind: 'video',
		source_uri: 'r2://scratch/org/clip.mp4',
		output: 'both',
		max_duration_sec: 720
	});
	assert.deepEqual([job.funding, job.watermark, job.max_duration_sec], ['plan', false, 720]);
	assert.deepEqual(job.reserved, { unit: 'minute', units: 12 });
	({ sent, fetch } = answering(() => queued('document', 'sandbox', { unit: 'scan', units: 1 }, null)));
	const scan = await cloud(fetch).createJob({ sourceUri: 'r2://scratch/org/input.pdf', model: 'doc-redact', sandbox: true });
	assert.equal(sent[0].body.sandbox, true);
	assert.deepEqual([scan.funding, scan.watermark, scan.max_duration_sec], ['sandbox', true, null]);
	assert.deepEqual(scan.reserved, { unit: 'scan', units: 1 });
});

test('a job read back states no envelope, and a malformed reservation is no answer', async () => {
	const job = await cloud(async () => Response.json(await cloudJob())).getJob('job_0000000000000001');
	assert.deepEqual([job.funding, job.watermark, job.max_duration_sec, job.reserved], [undefined, undefined, undefined, undefined]);
	for (const reserved of [{ unit: 'scan' }, { unit: 'scan', units: '1' }, { unit: 1, units: 1 }]) {
		const { fetch } = answering(() => queued('document', 'pack', reserved, null));
		await assert.rejects(cloud(fetch).createJob({ sourceUri: 'r2://scratch/org/input.pdf', model: 'doc-redact' }), /Malformed batch job response envelope/, JSON.stringify(reserved));
	}
});

test('no quote and no consent are left to send', () => {
	for (const retired of ['acceptQuote', 'Quote', 'QuoteLine', 'Accept']) assert.equal(retired in sdk, false, retired);
	assert.equal('createQuote' in MilliframeClient.prototype, false);
});

test('a refused job says how far short it is', async () => {
	const planShort = {
		error: 'allowance_exhausted',
		message: 'This job may use 240 minutes of media and the plan has 12.5 left this month.',
		unit: 'media_minutes',
		needed: 240,
		plan_left: 12.5,
		packs_left: 0,
		resets_on: '2027-01-01'
	};
	const packsShort = { error: 'units_exhausted', message: 'Add a pack.', unit: 'scans', needed: 1, packs_left: 0 };
	const malformed = { error: 'allowance_exhausted', message: 'Short.', needed: '240', plan_left: true, unit: 7 };
	for (const [body, members] of [
		[planShort, ['media_minutes', 240, 12.5, 0, '2027-01-01']],
		[packsShort, ['scans', 1, undefined, 0, undefined]],
		[malformed, [undefined, undefined, undefined, undefined, undefined]]
	]) {
		const { sent, fetch } = answering(() => Response.json(body, { status: 402 }));
		const client = new MilliframeClient({ apiKey: 'test-key', baseUrl: BASE, maxRetries: 2, retryBackoffMs: 1, fetch });
		const err = await client.createJob({ sourceUri: 'r2://scratch/a.mp4', model: 'pii-video', idempotencyKey: 'idem-0000-0001' }).catch((caught) => caught);
		assert.ok(err instanceof PaymentRequiredError, body.error);
		assert.equal(sent.length, 1, 'a 402 is never asked again');
		assert.deepEqual([err.statusCode, err.code], [402, body.error]);
		assert.deepEqual([err.unit, err.needed, err.planLeft, err.packsLeft, err.resetsOn], members, body.error);
	}
});

test('a used-up Sandbox month is not asked again, a full house of jobs is', async () => {
	const month = { error: 'sandbox_quota_exceeded', message: "This month's free scans are used.", resets_on: '2027-01-01' };
	const busy = { error: 'concurrency_limit', message: '1 job(s) are running.', limit: 1, in_flight: 1 };
	for (const [body, asked] of [[month, 1], [busy, 3]]) {
		const { sent, fetch } = answering(() => Response.json(body, { status: 429 }));
		const client = new MilliframeClient({ apiKey: 'test-key', baseUrl: BASE, maxRetries: 2, retryBackoffMs: 1, fetch });
		const err = await client.createJob({ sourceUri: 'r2://scratch/a.pdf', model: 'doc-redact', idempotencyKey: 'idem-0000-0002' }).catch((caught) => caught);
		assert.ok(err instanceof RateLimitError, body.error);
		assert.equal(sent.length, asked, body.error);
		assert.equal(err.code, body.error);
	}
});

test('the four-hour cap and the other bounds are said before sending', async () => {
	const { sent, fetch } = noRequest();
	const client = cloud(fetch);
	for (const bounds of [{ maxDurationSec: 14401 }, { maxDurationSec: 0 }, { outputTtlSec: 78001 }, { outputTtlSec: 60 }, { chunkSec: 301 }]) {
		await assert.rejects(client.createJob({ sourceUri: 'r2://scratch/a.mp4', model: 'pii-video', ...bounds }), ValidationError, JSON.stringify(bounds));
	}
	// A patch of five digits is no pin the API takes.
	await assert.rejects(client.createJob({ sourceUri: 'r2://scratch/a.mp4', model: 'pii-video@2026.12.12345' }), /version pin/);
	assert.deepEqual(sent, []);
});

test('a 3D asset is a media kind of its own', async () => {
	const { sent, fetch } = answering(() => queued('3d', 'pack', { unit: 'scan', units: 1 }, null));
	const job = await cloud(fetch).createJob({ sourceUri: 'r2://scratch/org/scene.usdz', model: 'hand-pose-3d', mediaKind: '3d' });
	assert.equal(sent[0].body.media_kind, '3d');
	assert.deepEqual([job.media_kind, job.funding, job.reserved.unit], ['3d', 'pack', 'scan']);
});
