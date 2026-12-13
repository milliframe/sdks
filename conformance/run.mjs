// The TypeScript half of `make conformance` (conformance/run.py drives it): reads the plan on standard input, runs each
// item through this checkout's built SDK (typescript/dist) exactly as run.py runs it through the Python SDK, and
// writes each outcome, by item, on standard output. It reads the mounted files the plan names and writes nothing.
import { readFileSync } from 'node:fs';

const sdk = await import(new URL('../typescript/dist/index.js', import.meta.url));
const {
	ApiError,
	MilliframeClient,
	MilliframeError,
	ValidationError,
	canonicalJson,
	computeCustodyDigest,
	computeParamsSha256,
	parseJson,
	semanticProblems,
	verifyCustodyDigest,
	DIGEST_MEMBERS
} = sdk;

const sorted = (values) => [...new Set(values)].sort();

function outcome(accepted, codes = [], checks = {}) {
	return {
		accepted: Boolean(accepted),
		codes: sorted(codes),
		checks: Object.fromEntries(Object.entries(checks).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
	};
}

const readDocument = (path) => parseJson(readFileSync(path));
const files = new Map();
/** A vector as this SDK reads it from its own file: every number literal kept. */
function vectorOf(source) {
	if (!files.has(source.path)) files.set(source.path, readDocument(source.path));
	return files.get(source.path)[source.family][source.index];
}

/** As run.py's verify_document: a document the SDK cannot read is refused as unreadable. */
async function verifyDocument(kind, doc) {
	if (doc === null || typeof doc !== 'object' || Array.isArray(doc)) return outcome(false, ['unreadable']);
	const required = {
		event: ['schema_version', 'session_id', 'delivery_mode', 'mode', 'runtime_ms', 'engine_bundle', 'engine_bundle_hash', 'ok', 'fused_verdict'],
		job: ['schema_version', 'job_id', 'status', 'delivery_mode', 'source_uri', 'media_kind', 'models', 'output_ttl_sec', 'created_at_utc'],
		receipt: ['digest_sha256', 'input_sha256', 'params_sha256', 'signer_kind']
	}[kind];
	if (required.some((member) => !(member in doc))) return outcome(false, ['unreadable']);
	if (kind !== 'receipt' && (doc.custody === null || doc.custody === undefined)) {
		const codes = semanticProblems(doc).map((problem) => problem.code);
		return outcome(codes.length === 0, codes);
	}
	const check = await verifyCustodyDigest(doc);
	return outcome(check.ok, check.codes);
}

async function receiptVector(vector) {
	const receipt = vector.receipt;
	const checks = {};
	if (vector.custody_payload !== null && vector.custody_payload !== undefined) {
		const payload = { schema: 'milliframe.custody.v1' };
		for (const member of DIGEST_MEMBERS) payload[member] = receipt[member] ?? null;
		checks.payload_text = canonicalJson(payload) === vector.custody_payload;
		checks.digest = (await computeCustodyDigest(receipt)) === receipt.digest_sha256;
	}
	if (vector.statement !== null && vector.statement !== undefined) {
		const statement = {
			digest_sha256: receipt.digest_sha256 ?? null,
			schema: 'milliframe.receipt.v1',
			signed_at_utc: receipt.signed_at_utc ?? null,
			signer_kind: receipt.signer_kind ?? null,
			signing_key_id: receipt.signing_key_id ?? null
		};
		checks.statement_text = canonicalJson(statement) === vector.statement;
	}
	const check = await verifyCustodyDigest(receipt);
	return outcome(check.ok, check.codes, checks);
}

async function paramsVector(vector) {
	const stated = await computeParamsSha256({ models: vector.models, modelOptions: vector.model_options, output: vector.output, mode: vector.mode });
	return outcome(true, [], { params: stated === vector.params_sha256 });
}

/** A request body without the members it leaves unsaid (null, an empty options map). */
function dropped(body) {
	return Object.fromEntries(
		Object.entries(body).filter(([name, value]) => value !== null && value !== undefined && !(name === 'model_options' && JSON.stringify(value) === '{}'))
	);
}

/** As run.py's normalized_request: an analyze request's packs as ids with their pins apart, output both by default. */
function normalizedRequest(route, body) {
	if (body === null || typeof body !== 'object' || Array.isArray(body)) return body;
	const out = dropped(body);
	if (route === 'POST /v1/analyze') {
		const entries = out.models ?? (out.model !== undefined ? [out.model] : []);
		delete out.models;
		delete out.model;
		const versions = { ...(out.model_versions ?? {}) };
		delete out.model_versions;
		const ids = [];
		for (const entry of entries) {
			const [name, ...rest] = String(entry).split('@');
			ids.push(name);
			if (rest.length > 0) versions[name] = rest.join('@');
		}
		out.models = ids;
		if (Object.keys(versions).length > 0) out.model_versions = versions;
		out.output ??= 'both';
	}
	return out;
}

/** Deep equality of two JSON values, members in any order. */
function same(left, right) {
	if (left === right) return true;
	if (typeof left === 'number' && typeof right === 'number') return left === right;
	if (left === null || right === null || typeof left !== 'object' || typeof right !== 'object') return false;
	if (Array.isArray(left) !== Array.isArray(right)) return false;
	if (Array.isArray(left)) return left.length === right.length && left.every((item, index) => same(item, right[index]));
	const keys = Object.keys(left).sort();
	return same(keys, Object.keys(right).sort()) && keys.every((key) => same(left[key], right[key]));
}

function consoleCall(client, route, request) {
	const stated = request !== null && typeof request === 'object' ? request : {};
	switch (route) {
		case 'GET /v1/status':
			return () => client.status();
		case 'POST /v1/uploads':
			return () => client.createUpload({ filename: stated.filename, sizeBytes: stated.size_bytes, contentType: stated.content_type ?? undefined });
		case 'POST /v1/quotes':
			return () =>
				client.createQuote({
					requestId: stated.request_id,
					mediaKind: stated.media_kind,
					models: stated.models,
					durationSec: stated.duration_sec ?? undefined,
					sourceFps: stated.source_fps ?? undefined,
					sandbox: stated.sandbox ?? undefined
				});
		case 'POST /v1/analyze': {
			const names = {
				source_uri: 'sourceUri',
				media_kind: 'mediaKind',
				model_versions: 'modelVersions',
				model_options: 'modelOptions',
				preset: 'preset',
				output: 'output',
				chunk_sec: 'chunkSec',
				output_ttl_sec: 'outputTtlSec',
				webhook_url: 'webhookUrl',
				max_duration_sec: 'maxDurationSec',
				sandbox: 'sandbox',
				accept: 'accept'
			};
			const options = {};
			for (const [wire, name] of Object.entries(names)) if (stated[wire] !== null && stated[wire] !== undefined) options[name] = stated[wire];
			if ('models' in stated) options.models = stated.models;
			else if ('model' in stated) options.model = stated.model;
			return () => client.createJob(options);
		}
		case 'GET /v1/jobs/{job_id}/receipt':
			return () => client.getReceipt('job_0000000000conformance');
		case 'GET /v1/jobs/{job_id}':
			return () => client.getJob('job_0000000000conformance');
		case 'GET /v1/jobs':
			return () => client.listJobs();
		default:
			throw new Error(`no call for ${route}`);
	}
}

async function replayConsole(exchange) {
	const { route, status, response } = exchange;
	const sent = [];
	const client = new MilliframeClient({
		apiKey: 'conformance-key',
		baseUrl: 'https://api.example.invalid',
		maxRetries: 0,
		fetch: async (url, init) => {
			sent.push({ url: String(url), body: init?.body });
			return new Response(JSON.stringify(response), { status, headers: { 'content-type': 'application/json' } });
		}
	});
	let result;
	try {
		result = await consoleCall(client, route, exchange.request)();
	} catch (err) {
		if (err instanceof ValidationError && sent.length === 0) return outcome(false, ['refused_before_sending']);
		if (err instanceof ApiError) return outcome(false, [`raised:${err.name}:${err.code}`]);
		if (err instanceof MilliframeError) return outcome(false, [`raised:${err.name}`]);
		throw err;
	}
	const checks = {};
	if (exchange.request !== null && exchange.request !== undefined) {
		const body = sent.length > 0 && typeof sent[0].body === 'string' ? JSON.parse(sent[0].body) : null;
		checks.sent_as_stated = same(normalizedRequest(route, body), normalizedRequest(route, exchange.request));
	}
	if (route === 'GET /v1/jobs/{job_id}/receipt') {
		const check = await verifyCustodyDigest(result);
		return outcome(check.ok, check.codes, checks);
	}
	if (route === 'POST /v1/analyze') {
		checks.read = result.job_id === response.job.job_id && result.hold_usd === response.hold_usd;
		return outcome(true, semanticProblems(result).map((problem) => problem.code), checks);
	}
	const identity = { 'GET /v1/status': 'status', 'POST /v1/uploads': 'upload_id', 'POST /v1/quotes': 'quote_id' }[route];
	if (identity !== undefined) checks.read = result[identity] === response[identity];
	return outcome(true, [], checks);
}

async function run(item) {
	switch (item.kind) {
		case 'event':
		case 'job':
		case 'receipt':
			return verifyDocument(item.kind, readDocument(item.path));
		case 'receipt_vector':
			return receiptVector(vectorOf(item.source));
		case 'params_vector':
			return paramsVector(vectorOf(item.source));
		case 'console':
			return replayConsole(readDocument(item.path));
		default:
			return null;
	}
}

const chunks = [];
for await (const chunk of process.stdin) chunks.push(chunk);
const plan = JSON.parse(Buffer.concat(chunks).toString('utf8'));
const results = {};
for (const item of plan) results[item.id] = await run(item);
process.stdout.write(JSON.stringify(results));
