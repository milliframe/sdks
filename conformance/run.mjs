// The TypeScript half of the contracts part of `make conformance` (conformance/run.py drives it): reads the plan on
// standard input, runs each item through this checkout's built SDK (typescript/dist) exactly as run.py runs it through
// the Python SDK, and writes each outcome, by item, on standard output. It reads the mounted files the plan names and
// writes nothing. The API part has a runner of its own (conformance/api.mjs).
import { readFileSync } from 'node:fs';

const sdk = await import(new URL('../typescript/dist/index.js', import.meta.url));
const {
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
