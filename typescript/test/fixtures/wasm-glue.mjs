// A stand-in for a bundle's JavaScript glue, shaped as the engine's own (`Mounted`, `Redacted`, `Window`, `tool_pin`,
// `rulebook`, the web build's `default` init) and answering with what the engine wrote: the answers of fixtures/engine/,
// byte for byte. Only what no fixture holds is made here: a weight gate over a file of any size, whose report is
// sealed by a canonical writer of its own (JSON.stringify of sorted keys, two spaces, a newline), not the SDK's.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { formDataBoundary, readFormData } from '../../dist/multipart.js';

const FIXTURES = new URL('./engine/', import.meta.url);
export const read = (name) => new Uint8Array(readFileSync(new URL(name, FIXTURES)));
export const ANSWERS = JSON.parse(readFileSync(new URL('answers.json', FIXTURES), 'utf8'));
const text = (bytes) => new TextDecoder().decode(bytes);

/** The parts of a recorded answer: the event line, and what the pack handed on beside it (or null). */
export function recorded(key) {
	const entry = ANSWERS[key];
	const body = read(entry.body);
	const boundary = formDataBoundary(entry.content_type);
	if (boundary === null) return { line: text(body).trim(), handed: null, input: read(entry.input) };
	const parts = readFormData(body, boundary);
	const event = parts.find((part) => part.name === 'event');
	const other = parts.find((part) => part.name !== 'event');
	return { line: text(event.bytes).trim(), handed: other ? other.bytes : null, input: read(entry.input) };
}

const sortedKeys = (value) =>
	Array.isArray(value) ? value.map(sortedKeys) : value && typeof value === 'object' ? Object.fromEntries(Object.keys(value).sort().map((key) => [key, sortedKeys(value[key])])) : value;
/** A report sealed as the engine seals it: result_sha256 over the canonical JSON of every other member. */
export function sealed(report) {
	const digest = createHash('sha256').update(`${JSON.stringify(sortedKeys(report), null, 2)}\n`).digest('hex');
	return { ...report, result_sha256: `sha256:${digest}` };
}

/** A safetensors file of `size` bytes that is never made: its header is, and every slice of it reads as the file would. */
export function hugeSafetensors(size, { tensors = 3, name = 'model.safetensors' } = {}) {
	const header = {};
	for (let index = 0; index < tensors; index += 1) header[`layer.${index}.weight`] = { dtype: 'F16', shape: [8192, 8192], data_offsets: [0, 0] };
	const json = new TextEncoder().encode(JSON.stringify(header));
	const prefix = new Uint8Array(8 + json.length);
	new DataView(prefix.buffer).setBigUint64(0, BigInt(json.length), true);
	prefix.set(json, 8);
	const stats = { sliced: 0, slices: [] };
	return {
		size,
		name,
		stats,
		headerBytes: json.length,
		slice(start, end) {
			stats.sliced += end - start;
			stats.slices.push([start, end]);
			return {
				async arrayBuffer() {
					const out = new Uint8Array(end - start);
					for (let at = start; at < Math.min(end, prefix.length); at += 1) out[at - start] = prefix[at];
					return out.buffer;
				}
			};
		}
	};
}

/**
 * The glue of a bundle that mounts `pack`. `how` changes what it does: `devKeys`, `refuseMount`, and for the weight
 * gate `stuck` (asks again for what it holds), `refuse` (refuses the request), `badSeal`, `wrongSize`. `tamper(raw)`
 * changes a raw answer before it is handed back. Each call is recorded in `glue.calls`.
 */
export function makeGlue(pack, how = {}) {
	const calls = [];
	const record = (name, detail = {}) => calls.push({ name, ...detail });
	const flip = (raw, kind) => {
		if (kind === 'redact' && raw.handed) raw.handed[raw.handed.length - 3] ^= 1;
		return raw;
	};
	const tamper = how.tamper ?? (how.flipPayload ? flip : (raw) => raw);

	function gate(window, extension, rulebookVersion) {
		if (how.refuse) return JSON.stringify({ error: { code: 'request_refused', reasons: ['the artifact is not read from slices'] } });
		if (how.pickle) {
			// The engine's own last answer for a 67-byte pickle that calls getcwd, once 67 bytes are held (weights-getcwd.report.json).
			return window.at(0, window.total) === null ? JSON.stringify({ need: { offset: 0, bytes: window.total }, bytes_held: 0 }) : text(read('weights-getcwd.report.json'));
		}
		const head = window.at(0, 8);
		if (head === null || how.stuck) return JSON.stringify({ need: { offset: 0, bytes: 8 }, bytes_held: window.bytes_held() });
		const length = Number(new DataView(head.buffer, head.byteOffset, 8).getBigUint64(0, true));
		const json = window.at(8, length);
		if (json === null) return JSON.stringify({ need: { offset: 8, bytes: length }, bytes_held: window.bytes_held() });
		const header = JSON.parse(text(json));
		const engine = { name: 'mf-agent-cdr', version: '0.1.0', ...(rulebookVersion ? { rulebook_version: rulebookVersion } : {}) };
		let report = sealed({
			schema: 'milliframe.agent_payload_cdr.weights.v1',
			engine,
			format: extension === 'safetensors' ? 'safetensors' : null,
			input: { bytes: how.wrongSize ? window.total + 1 : window.total, bytes_fetched_by_the_gate: 8 + length, sha256: null },
			metadata: { header_bytes: length, tensors: Object.keys(header).length },
			reason_codes: [],
			state: 'analyzed',
			verdict: 'pass'
		});
		if (how.badSeal) report = { ...report, verdict: 'quarantine' };
		return JSON.stringify({ report, bytes_held: window.bytes_held() });
	}

	class Window {
		constructor(total) {
			if (!Number.isSafeInteger(total) || total < 0) throw new Error("the file's length is a whole number of bytes");
			this.total = total;
			this.held = new Map();
			this.count = 0;
			record('Window', { total });
		}
		supply(offset, bytes) {
			if (offset + bytes.length > this.total) throw new Error(`a stretch of ${bytes.length} bytes at ${offset} ends past the file's ${this.total} bytes`);
			const before = this.held.get(offset);
			if (before !== undefined && Buffer.compare(Buffer.from(before), Buffer.from(bytes)) !== 0) throw new Error(`the bytes at ${offset} differ from the ones handed over before`);
			if (before === undefined) {
				this.held.set(offset, Uint8Array.from(bytes));
				this.count += bytes.length;
			}
			record('supply', { offset, bytes: bytes.length });
		}
		at(offset, length) {
			const held = this.held.get(offset);
			return held !== undefined && held.length >= length ? held.subarray(0, length) : null;
		}
		bytes_held() {
			return this.count;
		}
		audit(extension) {
			return tamper(gate(this, extension, null), 'window');
		}
		free() {
			record('Window.free');
		}
	}

	const answers = {
		'doc-redact': (request) => recorded(JSON.parse(request).model_options?.['doc-redact']?.deny_terms ? 'doc-redact-terms' : 'doc-redact'),
		'agent-payload-cdr': () => recorded('agent-payload-cdr'),
		'doc-forensics': () => recorded('doc-forensics-json')
	};
	const json = { 'doc-redact': () => recorded('doc-redact-json'), 'agent-payload-cdr': () => recorded('agent-payload-cdr'), 'doc-forensics': () => recorded('doc-forensics-json') };

	class Mounted {
		constructor(bundle, optionsJson) {
			if (bundle.byteLength === 0) throw new Error('the bundle is empty');
			if (how.refuseMount) throw new Error('doc-redact (pro) needs a licence');
			this.options = JSON.parse(optionsJson);
			record('Mounted', { options: this.options });
		}
		models() {
			return JSON.stringify({ [pack]: '2026.12.0' });
		}
		trial_notice() {
			return how.trial ? '[milliframe-trial] 9 days left' : undefined;
		}
		analyze(input, requestJson) {
			record('analyze', { input: input.length, request: requestJson });
			return tamper(json[pack]().line, 'analyze');
		}
		free() {
			record('Mounted.free');
		}
	}
	if (pack === 'doc-redact') {
		Mounted.prototype.redact = function redact(input, requestJson) {
			record('redact', { input: input.length, request: requestJson });
			const answer = answers[pack](requestJson);
			let handed = answer.handed === null ? undefined : Uint8Array.from(answer.handed);
			const raw = tamper({ line: answer.line, handed }, 'redact');
			handed = raw.handed;
			return {
				get event() {
					return raw.line;
				},
				pdf() {
					const once = handed;
					handed = undefined;
					return once;
				},
				free() {
					record('Redacted.free');
				}
			};
		};
		Mounted.prototype.rulebook = function rulebook() {
			return JSON.stringify({ exemptions: ['(b)(6)', 'PII'], rules: ['us_ssn', 'email', 'iban_mod97'], version: '2026.12.0' });
		};
	}
	if (pack === 'agent-payload-cdr') {
		Mounted.prototype.disarm = function disarm(input, requestJson) {
			record('disarm', { input: input.length, request: requestJson });
			// What the engine's wasm32 build wrote, asked to read the message as a payload (sanitizePayload's request).
			if (JSON.parse(requestJson).model_options?.['agent-payload-cdr']?.input === 'payload') return tamper(text(read('agent-payload-cdr.disarm-payload.json')), 'disarm');
			const answer = answers[pack](requestJson);
			const line = `{"event":${answer.line},"sanitized_payload":${answer.handed === null ? 'null' : JSON.stringify(text(answer.handed))}}`;
			return tamper(line, 'disarm');
		};
		Mounted.prototype.audit_window = function auditWindow(window, requestJson) {
			record('audit_window', { request: requestJson });
			const options = JSON.parse(requestJson).model_options?.['agent-payload-cdr'] ?? {};
			return tamper(gate(window, options.extension ?? '', '2026.12.0'), 'window');
		};
	}

	const glue = {
		calls,
		version: () => 'milliframe-engine 0.1.0',
		dev_keys: () => how.devKeys === true,
		verify_pack: (bundle, runGolden) =>
			bundle.byteLength > 0
				? JSON.stringify({ ok: true, report: { model_id: pack, golden: runGolden ? 'passed' : 'not_run' } })
				: JSON.stringify({ ok: false, problems: ['the bundle is empty'] }),
		verify_license: (token, nowUnix, hostname) =>
			token === 'valid-browser-token'
				? JSON.stringify({ ok: true, jti: 'lic_BROWSER01', tier: 'pro', models: [pack], watermark: false, max_clip_sec: null, exp: nowUnix + 86400, terms: { hostname } })
				: JSON.stringify({ ok: false, problems: ['invalid signature'] }),
		Mounted
	};
	if (how.web) {
		glue.default = async (init) => {
			record('init', { init });
			if (how.slowInit) await new Promise((resolve) => setTimeout(resolve, how.slowInit));
		};
	}
	if (pack === 'doc-redact') {
		glue.rulebook = () => JSON.stringify({ exemptions: ['(b)(6)', 'PII'], rules: ['us_ssn', 'email', 'iban_mod97'], version: '2026.12.0' });
	}
	if (pack === 'agent-payload-cdr') {
		glue.Window = Window;
		const listing = read('tool-pin.listing.json');
		glue.tool_pin = (bytes) => {
			record('tool_pin', { bytes: bytes.length });
			if (Buffer.compare(Buffer.from(bytes), Buffer.from(listing)) !== 0) {
				throw new Error('the listing is not pinned (rejected_corrupt): the payload is not the strict JSON a message is');
			}
			return tamper(text(read('tool-pin.json')), 'pin');
		};
	}
	return glue;
}
