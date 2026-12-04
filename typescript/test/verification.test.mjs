// Offline custody digest, canonical JSON, and webhook HMAC verification tests.
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { test } from 'node:test';
import {
	canonicalJson,
	computeCustodyDigest,
	computeParamsSha256,
	sha256Bytes,
	verifyCustodyDigest,
	verifyWebhookHeaders,
	verifyWebhookSignature
} from '../dist/index.js';

const encoder = new TextEncoder();

// Known-answer unsigned custody receipt vector.
const UNSIGNED_VECTOR = {
	bundle_sha256s: {
		'doc-forensics': 'sha256:d798e8118926e702a9dc4d5b3931fe584464bcace3fd49682f552086a289b09d'
	},
	digest_sha256: 'sha256:de5a4318485c007cfd29d6b81f16d7e9e2509c8411b4484393967ebd9d440982',
	input_sha256: 'sha256:aaeab4d2ca0d19227106d365c5bd7449a794ec2547cbd243fa2a3b5adcce0b58',
	output_sha256: null,
	outputs_sha256: {
		events_jsonl: 'sha256:585dd29b5d6ddff40ed261c46e2dc90cf748dbda52b7996d7c08fe63b3c9f9ba',
		result: 'sha256:720f755946a04f46685c4f74288c878055e4c59518726f0a6e4814a620fe9518'
	},
	params_sha256: 'sha256:d7c453abfe01db78c47d8ed1bd3d867b81e1b18c8075fdf30f9a6bacab7b10dc',
	pipeline_sha256s: {
		'doc-forensics': 'sha256:d92a69882265000e2ee842be0ba0edf65478b9f396c6b9c198cf35e042ac8c5f'
	},
	signature: null,
	signed_at_utc: null,
	signer_kind: 'none',
	signing_key_id: null
};

test('params_sha256 matches known contract vectors byte-for-byte', async () => {
	assert.equal(
		await computeParamsSha256({ models: ['doc-forensics'], output: 'json', mode: 'enforce' }),
		'sha256:d7c453abfe01db78c47d8ed1bd3d867b81e1b18c8075fdf30f9a6bacab7b10dc'
	);
	assert.equal(
		await computeParamsSha256({
			models: ['pii-audio', 'pii-audio-live', 'pii-video'],
			modelOptions: {
				'pii-video': {
					blur_style: 'pixelate',
					classes: ['face', 'plate'],
					exclude_track_ids: [1, 7]
				}
			},
			output: 'both',
			mode: 'enforce'
		}),
		'sha256:715aed6bd089b2220acc8b6308cebd193b22d52dc7664e0ba38e783d049014d6'
	);
});

test('canonicalJson sorts keys and rejects floats by default', () => {
	assert.throws(() => canonicalJson({ score: 0.5 }), RangeError);
	assert.equal(canonicalJson({ b: 1, a: null, empty: {} }), '{\n  "a": null,\n  "b": 1,\n  "empty": {}\n}\n');
});

test('unsigned custody vector verifies and tampered variants fail', async () => {
	assert.equal(await computeCustodyDigest(UNSIGNED_VECTOR), UNSIGNED_VECTOR.digest_sha256);

	const okRes = await verifyCustodyDigest(UNSIGNED_VECTOR);
	assert.equal(okRes.ok, true);
	assert.deepEqual(okRes.problems, []);
	assert.equal(okRes.computedDigest, UNSIGNED_VECTOR.digest_sha256);

	// Tampered digest
	const badDigest = await verifyCustodyDigest({ ...UNSIGNED_VECTOR, digest_sha256: `sha256:${'0'.repeat(64)}` });
	assert.equal(badDigest.ok, false);
	assert.ok(badDigest.problems.some((p) => p.includes('digest_sha256 mismatch')));

	// Pack mismatch
	const badPacks = {
		...UNSIGNED_VECTOR,
		pipeline_sha256s: { 'pii-video': `sha256:${'1'.repeat(64)}` }
	};
	badPacks.digest_sha256 = await computeCustodyDigest(badPacks);
	const resPacks = await verifyCustodyDigest(badPacks);
	assert.equal(resPacks.ok, false);
	assert.ok(resPacks.problems.some((p) => p.includes('same packs')));

	// Unsigned carrying a signing_key_id
	const badUnsigned = await verifyCustodyDigest({ ...UNSIGNED_VECTOR, signing_key_id: 'rcpt-key-selftest' });
	assert.equal(badUnsigned.ok, false);

	// Signed key-family prefix checks
	const badCloud = await verifyCustodyDigest({
		...UNSIGNED_VECTOR,
		signer_kind: 'milliframe_cloud_sig',
		signing_key_id: 'wrong-key-01',
		signature: `${'A'.repeat(86)}==`,
		signed_at_utc: '2026-12-01T12:00:00Z'
	});
	assert.equal(badCloud.ok, false);
	assert.ok(badCloud.problems.some((p) => p.includes('rcpt-key-')));

	const badCustomer = await verifyCustodyDigest({
		...UNSIGNED_VECTOR,
		signer_kind: 'customer_sig',
		signing_key_id: 'rcpt-key-reserved',
		signature: `${'A'.repeat(86)}==`,
		signed_at_utc: '2026-12-01T12:00:00Z'
	});
	assert.equal(badCustomer.ok, false);
	assert.ok(badCustomer.problems.some((p) => p.includes('reserved')));
});

test('verifyCustodyDigest checks embedded custody plus input/output/pack bytes', async () => {
	const rawIn = encoder.encode('raw-input');
	const rawOut = encoder.encode('raw-output');
	const rawPack = encoder.encode('pack-bytes');

	const custody = {
		input_sha256: await sha256Bytes(rawIn),
		output_sha256: await sha256Bytes(rawOut),
		outputs_sha256: { output_media: await sha256Bytes(rawOut) },
		bundle_sha256s: { 'pii-video': await sha256Bytes(rawPack) },
		pipeline_sha256s: { 'pii-video': await sha256Bytes(encoder.encode('{}\n')) },
		params_sha256: await computeParamsSha256({ models: ['pii-video'] }),
		signer_kind: 'none',
		signing_key_id: null,
		signature: null,
		signed_at_utc: null
	};
	custody.digest_sha256 = await computeCustodyDigest(custody);

	const job = { job_id: 'job_01CUSTODY1', custody };
	const ok = await verifyCustodyDigest(job, {
		inputBytes: rawIn,
		outputBytes: rawOut,
		outputs: { output_media: rawOut },
		packs: { 'pii-video': rawPack }
	});
	assert.equal(ok.ok, true);
	assert.deepEqual(ok.checkedFiles, {
		input: true,
		output_media: true,
		'output:output_media': true,
		'pack:pii-video': true
	});

	const bad = await verifyCustodyDigest(job, { inputBytes: encoder.encode('tampered') });
	assert.equal(bad.ok, false);
	assert.equal(bad.checkedFiles.input, false);
});

test('webhook HMAC-SHA256 verification handles valid, tampered, and expired deliveries', async () => {
	const secret = 'test_webhook_secret_value';
	const payload = '{"job_id":"job_01WH0001","status":"completed"}';
	const ts = 1796086800;
	const sig = createHmac('sha256', secret).update(`${ts}.${payload}`).digest('hex');

	assert.equal(await verifyWebhookSignature(payload, sig, ts, secret, { toleranceSec: 300, nowSec: ts + 60 }), true);
	assert.equal(
		await verifyWebhookSignature(encoder.encode(payload), sig.toUpperCase(), String(ts), secret, {
			toleranceSec: 300,
			nowSec: ts
		}),
		true
	);
	assert.equal(
		await verifyWebhookHeaders(
			payload,
			new Headers({ 'X-Milliframe-Signature': sig, 'X-Milliframe-Timestamp': String(ts) }),
			secret,
			{ toleranceSec: 300, nowSec: ts }
		),
		true
	);
	assert.equal(
		await verifyWebhookHeaders(
			payload,
			{ 'x-milliframe-signature': sig, 'x-milliframe-timestamp': String(ts) },
			secret,
			{ toleranceSec: null }
		),
		true
	);

	// Expired
	assert.equal(await verifyWebhookSignature(payload, sig, ts, secret, { toleranceSec: 300, nowSec: ts + 301 }), false);
	// Wrong secret / tampered payload / malformed signature
	assert.equal(await verifyWebhookSignature(payload, sig, ts, 'wrong', { toleranceSec: null }), false);
	assert.equal(await verifyWebhookSignature(`${payload} `, sig, ts, secret, { toleranceSec: null }), false);
	assert.equal(await verifyWebhookSignature(payload, 'zzzz', ts, secret, { toleranceSec: null }), false);
	assert.equal(await verifyWebhookHeaders(payload, {}, secret, { toleranceSec: null }), false);
});
