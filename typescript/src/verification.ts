/** Offline chain-of-custody SHA-256 and webhook HMAC-SHA256 verification using WebCrypto. */

import type {
	AnalysisMode,
	BatchJob,
	CustodyReceipt,
	CustodyVerification,
	InferenceEvent,
	OutputMode
} from './types.js';

export const CUSTODY_SCHEMA = 'milliframe.custody.v1';
export const DIGEST_MEMBERS = [
	'input_sha256',
	'output_sha256',
	'outputs_sha256',
	'bundle_sha256s',
	'pipeline_sha256s',
	'params_sha256'
] as const;

const SHA256_RE = /^sha256:[a-f0-9]{64}$/;
const HEX_64_RE = /^[a-f0-9]{64}$/;
const KEY_ID_RE = /^[a-z0-9][a-z0-9_-]{6,62}[a-z0-9]$/;
const SIGNATURE_B64_RE = /^[A-Za-z0-9+/]{86}==$/;
const UTC_SECONDS_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/;
const RESERVED_KEY_PREFIXES = ['lic-key-', 'rcpt-key-', 'mfpack-key-'];

const textEncoder = new TextEncoder();

/** Copy or slice bytes into a standalone `ArrayBuffer` (safe across strict BufferSource checks). */
export function toArrayBuffer(data: Uint8Array | ArrayBuffer): ArrayBuffer {
	if (data instanceof ArrayBuffer) return data;
	const copy = new Uint8Array(data.byteLength);
	copy.set(data);
	return copy.buffer;
}

export function toUint8Array(data: Uint8Array | ArrayBuffer): Uint8Array {
	return data instanceof Uint8Array ? data : new Uint8Array(data);
}

function compareCodePoints(left: string, right: string): number {
	const leftIter = left[Symbol.iterator]();
	const rightIter = right[Symbol.iterator]();
	while (true) {
		const a = leftIter.next();
		const b = rightIter.next();
		if (a.done && b.done) return 0;
		if (a.done) return -1;
		if (b.done) return 1;
		const cpA = a.value.codePointAt(0) ?? 0;
		const cpB = b.value.codePointAt(0) ?? 0;
		if (cpA !== cpB) return cpA - cpB;
	}
}

function formatCanonical(value: unknown, depth: number, allowFloats: boolean): string {
	if (value === null) return 'null';
	if (typeof value === 'boolean') return value ? 'true' : 'false';
	if (typeof value === 'string') return JSON.stringify(value);
	if (typeof value === 'number') {
		if (!Number.isFinite(value)) {
			throw new RangeError('Canonical JSON does not allow NaN or Infinity.');
		}
		if (!allowFloats && !Number.isInteger(value)) {
			throw new RangeError('Canonical custody JSON must not contain floating-point numbers.');
		}
		return Object.is(value, -0) ? '0' : JSON.stringify(value);
	}
	if (Array.isArray(value)) {
		if (value.length === 0) return '[]';
		const childIndent = '  '.repeat(depth + 1);
		const closeIndent = '  '.repeat(depth);
		const items = value.map((item) => `${childIndent}${formatCanonical(item, depth + 1, allowFloats)}`);
		return `[\n${items.join(',\n')}\n${closeIndent}]`;
	}
	if (typeof value === 'object') {
		const record = value as Record<string, unknown>;
		const keys = Object.keys(record).sort(compareCodePoints);
		if (keys.length === 0) return '{}';
		const childIndent = '  '.repeat(depth + 1);
		const closeIndent = '  '.repeat(depth);
		const entries = keys.map(
			(key) => `${childIndent}${JSON.stringify(key)}: ${formatCanonical(record[key], depth + 1, allowFloats)}`
		);
		return `{\n${entries.join(',\n')}\n${closeIndent}}`;
	}
	throw new TypeError(`Unsupported value type for canonical JSON: ${typeof value}`);
}

/**
 * Serialize a value in Milliframe's canonical UTF-8 JSON form:
 * object keys sorted by Unicode code point, two-space indentation,
 * non-ASCII preserved, and one trailing newline.
 */
export function canonicalJson(value: unknown, options: { allowFloats?: boolean } = {}): string {
	return `${formatCanonical(value, 0, options.allowFloats ?? false)}\n`;
}

function bytesToHex(bytes: Uint8Array): string {
	let hex = '';
	for (let i = 0; i < bytes.length; i += 1) {
		hex += bytes[i].toString(16).padStart(2, '0');
	}
	return hex;
}

function timingSafeEqualAscii(left: string, right: string): boolean {
	if (left.length !== right.length) return false;
	let diff = 0;
	for (let i = 0; i < left.length; i += 1) {
		diff |= left.charCodeAt(i) ^ right.charCodeAt(i);
	}
	return diff === 0;
}

/** Compute `sha256:<64-hex>` using WebCrypto `SubtleCrypto`. */
export async function sha256Bytes(data: Uint8Array | ArrayBuffer): Promise<string> {
	const digest = await globalThis.crypto.subtle.digest('SHA-256', toArrayBuffer(data));
	return `sha256:${bytesToHex(new Uint8Array(digest))}`;
}

/** Compute `params_sha256` over normalized request parameters. */
export async function computeParamsSha256(params: {
	models: string[];
	modelOptions?: Record<string, Record<string, unknown>>;
	output?: OutputMode;
	mode?: AnalysisMode;
}): Promise<string> {
	const normalizedOptions: Record<string, Record<string, unknown>> = {};
	const optsIn = params.modelOptions ?? {};
	for (const modelId of params.models) {
		normalizedOptions[modelId] = { ...(optsIn[modelId] ?? {}) };
	}
	const payload = {
		models: [...params.models],
		model_options: normalizedOptions,
		output: params.output ?? 'both',
		mode: params.mode ?? 'enforce'
	};
	return sha256Bytes(textEncoder.encode(canonicalJson(payload, { allowFloats: true })));
}

/** Compute `digest_sha256` from a custody receipt's six bound members. */
export async function computeCustodyDigest(
	receipt: CustodyReceipt | Record<string, unknown>
): Promise<string> {
	const rec = receipt as Record<string, unknown>;
	const payload: Record<string, unknown> = { schema: CUSTODY_SCHEMA };
	for (const member of DIGEST_MEMBERS) {
		payload[member] = rec[member] ?? null;
	}
	return sha256Bytes(textEncoder.encode(canonicalJson(payload, { allowFloats: false })));
}

export interface VerifyCustodyOptions {
	inputBytes?: Uint8Array | ArrayBuffer;
	outputBytes?: Uint8Array | ArrayBuffer;
	outputs?: Record<string, Uint8Array | ArrayBuffer>;
	packs?: Record<string, Uint8Array | ArrayBuffer>;
}

function extractReceipt(
	receiptOrDoc: CustodyReceipt | InferenceEvent | BatchJob | Record<string, unknown>
): Record<string, unknown> | null {
	if (receiptOrDoc === null || typeof receiptOrDoc !== 'object' || Array.isArray(receiptOrDoc)) {
		return null;
	}
	const doc = receiptOrDoc as Record<string, unknown>;
	if ('custody' in doc && !('digest_sha256' in doc)) {
		const embedded = doc.custody;
		return embedded !== null && typeof embedded === 'object' && !Array.isArray(embedded)
			? (embedded as Record<string, unknown>)
			: null;
	}
	return doc;
}

/**
 * Verify a custody receipt's canonical SHA-256 digest, cross-member bindings,
 * signer metadata structure, and optional input/output/pack bytes offline.
 */
export async function verifyCustodyDigest(
	receiptOrDoc: CustodyReceipt | InferenceEvent | BatchJob | Record<string, unknown>,
	options: VerifyCustodyOptions = {}
): Promise<CustodyVerification> {
	const receipt = extractReceipt(receiptOrDoc);
	if (!receipt) {
		return {
			ok: false,
			computedDigest: null,
			expectedDigest: null,
			problems: ['Document does not contain a custody receipt.'],
			checkedFiles: {}
		};
	}

	const problems: string[] = [];
	const checkedFiles: Record<string, boolean> = {};

	let expectedDigest: string | null =
		typeof receipt.digest_sha256 === 'string' && SHA256_RE.test(receipt.digest_sha256)
			? receipt.digest_sha256
			: null;
	if (!expectedDigest) {
		problems.push('digest_sha256 is missing or not a valid sha256:<64-hex> digest.');
	}

	for (const field of ['input_sha256', 'params_sha256'] as const) {
		const value = receipt[field];
		if (typeof value !== 'string' || !SHA256_RE.test(value)) {
			problems.push(`${field} is missing or not a valid sha256:<64-hex> digest.`);
		}
	}

	const outSha = receipt.output_sha256 ?? null;
	if (outSha !== null && (typeof outSha !== 'string' || !SHA256_RE.test(outSha))) {
		problems.push('output_sha256 must be null or a valid sha256:<64-hex> digest.');
	}

	const bundles = receipt.bundle_sha256s;
	const pipelines = receipt.pipeline_sha256s;
	const validBundles =
		bundles !== null &&
		typeof bundles === 'object' &&
		!Array.isArray(bundles) &&
		Object.keys(bundles as Record<string, unknown>).length > 0;
	const validPipelines =
		pipelines !== null &&
		typeof pipelines === 'object' &&
		!Array.isArray(pipelines) &&
		Object.keys(pipelines as Record<string, unknown>).length > 0;

	if (!validBundles) {
		problems.push('bundle_sha256s must be a non-empty object.');
	} else {
		for (const [modelId, digestVal] of Object.entries(bundles as Record<string, unknown>)) {
			if (typeof digestVal !== 'string' || !SHA256_RE.test(digestVal)) {
				problems.push(`bundle_sha256s[${JSON.stringify(modelId)}] is not a valid sha256 digest.`);
			}
		}
	}

	if (!validPipelines) {
		problems.push('pipeline_sha256s must be a non-empty object.');
	} else {
		for (const [modelId, digestVal] of Object.entries(pipelines as Record<string, unknown>)) {
			if (typeof digestVal !== 'string' || !SHA256_RE.test(digestVal)) {
				problems.push(`pipeline_sha256s[${JSON.stringify(modelId)}] is not a valid sha256 digest.`);
			}
		}
	}

	if (validBundles && validPipelines) {
		const bundleKeys = Object.keys(bundles as Record<string, unknown>).sort();
		const pipeKeys = Object.keys(pipelines as Record<string, unknown>).sort();
		if (bundleKeys.length !== pipeKeys.length || bundleKeys.some((k, i) => k !== pipeKeys[i])) {
			problems.push('bundle_sha256s and pipeline_sha256s do not name the same packs.');
		}
	}

	const outputsMap = receipt.outputs_sha256 ?? null;
	if (outputsMap !== null) {
		if (
			typeof outputsMap !== 'object' ||
			Array.isArray(outputsMap) ||
			Object.keys(outputsMap as Record<string, unknown>).length === 0
		) {
			problems.push('outputs_sha256 must be null or a non-empty object.');
		} else {
			const outRecord = outputsMap as Record<string, unknown>;
			for (const [label, digestVal] of Object.entries(outRecord)) {
				if (typeof digestVal !== 'string' || !SHA256_RE.test(digestVal)) {
					problems.push(`outputs_sha256[${JSON.stringify(label)}] is not a valid sha256 digest.`);
				}
			}
			if ('output_media' in outRecord && outRecord.output_media !== outSha) {
				problems.push('outputs_sha256.output_media does not match output_sha256.');
			}
		}
	}

	const signerKind = receipt.signer_kind;
	const signingKeyId = receipt.signing_key_id ?? null;
	const signature = receipt.signature ?? null;
	const signedAtUtc = receipt.signed_at_utc ?? null;

	if (typeof signerKind !== 'string' || signerKind.length === 0) {
		problems.push('signer_kind is missing or invalid.');
	} else if (signerKind === 'none') {
		if (signingKeyId !== null || signature !== null || signedAtUtc !== null) {
			problems.push(
				"Unsigned receipt (signer_kind='none') must have null signing_key_id, signature, and signed_at_utc."
			);
		}
	} else {
		if (typeof signingKeyId !== 'string' || !KEY_ID_RE.test(signingKeyId)) {
			problems.push('Signed receipt has missing or malformed signing_key_id.');
		} else {
			if (signerKind.startsWith('milliframe_cloud_') && !signingKeyId.startsWith('rcpt-key-')) {
				problems.push("Cloud-signed receipt must use a key ID with prefix 'rcpt-key-'.");
			}
			if (
				signerKind.startsWith('customer_') &&
				RESERVED_KEY_PREFIXES.some((prefix) => signingKeyId.startsWith(prefix))
			) {
				problems.push('Customer-signed receipt must not use a reserved Milliframe key ID prefix.');
			}
		}
		if (typeof signature !== 'string' || !SIGNATURE_B64_RE.test(signature)) {
			problems.push('Signed receipt has missing or malformed padded base64 signature.');
		}
		if (typeof signedAtUtc !== 'string' || !UTC_SECONDS_RE.test(signedAtUtc)) {
			problems.push('Signed receipt has missing or malformed signed_at_utc timestamp.');
		}
	}

	let computedDigest: string | null = null;
	try {
		computedDigest = await computeCustodyDigest(receipt);
	} catch (err) {
		problems.push(`Could not canonicalize custody payload: ${err instanceof Error ? err.message : String(err)}`);
	}

	if (computedDigest !== null && expectedDigest !== null) {
		if (!timingSafeEqualAscii(computedDigest, expectedDigest)) {
			problems.push(`digest_sha256 mismatch: expected ${expectedDigest}, computed ${computedDigest}.`);
		}
	}

	if (options.inputBytes !== undefined) {
		const actual = await sha256Bytes(options.inputBytes);
		const matched = typeof receipt.input_sha256 === 'string' && timingSafeEqualAscii(actual, receipt.input_sha256);
		checkedFiles.input = matched;
		if (!matched) {
			problems.push(`Input SHA-256 mismatch: hashed to ${actual}.`);
		}
	}

	if (options.outputBytes !== undefined) {
		const actual = await sha256Bytes(options.outputBytes);
		const matched = typeof outSha === 'string' && timingSafeEqualAscii(actual, outSha);
		checkedFiles.output_media = matched;
		if (!matched) {
			problems.push(`Output SHA-256 mismatch: hashed to ${actual}.`);
		}
	}

	if (options.outputs) {
		const outRecord =
			outputsMap !== null && typeof outputsMap === 'object' && !Array.isArray(outputsMap)
				? (outputsMap as Record<string, unknown>)
				: {};
		for (const [label, bytes] of Object.entries(options.outputs)) {
			const actual = await sha256Bytes(bytes);
			const expected = outRecord[label];
			const matched = typeof expected === 'string' && timingSafeEqualAscii(actual, expected);
			checkedFiles[`output:${label}`] = matched;
			if (!matched) {
				problems.push(`Output ${JSON.stringify(label)} SHA-256 mismatch: hashed to ${actual}.`);
			}
		}
	}

	if (options.packs) {
		const bundleRecord = validBundles ? (bundles as Record<string, unknown>) : {};
		for (const [modelId, bytes] of Object.entries(options.packs)) {
			const actual = await sha256Bytes(bytes);
			const expected = bundleRecord[modelId];
			const matched = typeof expected === 'string' && timingSafeEqualAscii(actual, expected);
			checkedFiles[`pack:${modelId}`] = matched;
			if (!matched) {
				problems.push(`Pack ${JSON.stringify(modelId)} SHA-256 mismatch: hashed to ${actual}.`);
			}
		}
	}

	return {
		ok: problems.length === 0,
		computedDigest,
		expectedDigest,
		problems,
		checkedFiles
	};
}

export interface VerifyWebhookOptions {
	/** Maximum allowed age/skew in seconds (default 300; pass `null` to skip clock check). */
	toleranceSec?: number | null;
	/** Explicit Unix epoch timestamp in seconds for deterministic tests. */
	nowSec?: number;
}

/**
 * Verify a Milliframe webhook `X-Milliframe-Signature` header using WebCrypto HMAC-SHA256.
 *
 * Signs `"<timestamp>." + rawPayloadBytes` with the organization's webhook secret.
 */
export async function verifyWebhookSignature(
	payload: Uint8Array | string,
	signature: string,
	timestamp: string | number,
	secret: string,
	options: VerifyWebhookOptions = {}
): Promise<boolean> {
	if (typeof secret !== 'string' || secret.length === 0) return false;
	if (typeof signature !== 'string') return false;
	const sigClean = signature.trim().toLowerCase();
	if (!HEX_64_RE.test(sigClean)) return false;

	let tsStr: string;
	let tsNum: number;
	if (typeof timestamp === 'number') {
		if (!Number.isInteger(timestamp)) return false;
		tsNum = timestamp;
		tsStr = String(timestamp);
	} else if (typeof timestamp === 'string') {
		tsStr = timestamp.trim();
		if (!/^-?\d+$/.test(tsStr)) return false;
		tsNum = Number(tsStr);
		if (!Number.isSafeInteger(tsNum)) return false;
	} else {
		return false;
	}

	const tolerance = options.toleranceSec === undefined ? 300 : options.toleranceSec;
	if (tolerance !== null) {
		if (tolerance < 0) return false;
		const now = options.nowSec ?? Math.floor(Date.now() / 1000);
		if (Math.abs(now - tsNum) > tolerance) return false;
	}

	const payloadBytes = typeof payload === 'string' ? textEncoder.encode(payload) : payload;
	const prefixBytes = textEncoder.encode(`${tsStr}.`);
	const message = new Uint8Array(prefixBytes.byteLength + payloadBytes.byteLength);
	message.set(prefixBytes, 0);
	message.set(payloadBytes, prefixBytes.byteLength);

	const key = await globalThis.crypto.subtle.importKey(
		'raw',
		toArrayBuffer(textEncoder.encode(secret)),
		{ name: 'HMAC', hash: 'SHA-256' },
		false,
		['sign']
	);
	const mac = await globalThis.crypto.subtle.sign('HMAC', key, toArrayBuffer(message));
	const expectedHex = bytesToHex(new Uint8Array(mac));
	return timingSafeEqualAscii(expectedHex, sigClean);
}

/** Extract `X-Milliframe-Signature` and `X-Milliframe-Timestamp` from headers and verify. */
export async function verifyWebhookHeaders(
	payload: Uint8Array | string,
	headers: Headers | Record<string, string | string[] | undefined>,
	secret: string,
	options: VerifyWebhookOptions = {}
): Promise<boolean> {
	let sig: string | null = null;
	let ts: string | null = null;

	if (typeof Headers !== 'undefined' && headers instanceof Headers) {
		sig = headers.get('x-milliframe-signature');
		ts = headers.get('x-milliframe-timestamp');
	} else {
		for (const [key, value] of Object.entries(headers)) {
			const lower = key.toLowerCase();
			const single = Array.isArray(value) ? value[0] : value;
			if (lower === 'x-milliframe-signature' && typeof single === 'string') sig = single;
			if (lower === 'x-milliframe-timestamp' && typeof single === 'string') ts = single;
		}
	}

	if (sig === null || ts === null) return false;
	return verifyWebhookSignature(payload, sig, ts, secret, options);
}
