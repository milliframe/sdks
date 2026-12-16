// The TypeScript half of the API part of `make conformance` (conformance/api.py drives it). It reads the plan on
// standard input, runs each item through this checkout's built SDK (typescript/dist) with a stand-in fetch, as api.py
// runs it through the Python SDK, and reads the SDK's published declarations (dist/index.d.ts) with the TypeScript
// compiler the package builds with: the members of each answer type, the closed set of each member's values, and the
// public methods of the client. It writes each outcome on standard output, and nothing anywhere else.
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const sdk = await import(new URL('../typescript/dist/index.js', import.meta.url));
const { MilliframeClient, ValidationError, status } = sdk;
const require = createRequire(new URL('../typescript/package.json', import.meta.url));
const ts = require('typescript');

const chunks = [];
for await (const chunk of process.stdin) chunks.push(chunk);
const plan = JSON.parse(Buffer.concat(chunks).toString('utf8'));

/** Python's keyword arguments, by their TypeScript option names. An argument with no name here fails the item. */
const OPTION_NAMES = {
	source_uri: 'sourceUri',
	file: 'data',
	filename: 'filename',
	content_type: 'contentType',
	model: 'model',
	models: 'models',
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
	idempotency_key: 'idempotencyKey',
	wait: 'wait',
	size_bytes: 'sizeBytes',
	limit: 'limit'
};

const camel = (name) => name.replace(/_([a-z])/g, (_, letter) => letter.toUpperCase());

function options(args) {
	const out = {};
	for (const [name, value] of Object.entries(args)) {
		if (!(name in OPTION_NAMES)) throw new Error(`no TypeScript option for ${name}`);
		out[OPTION_NAMES[name]] = value !== null && typeof value === 'object' && 'utf8' in value ? new TextEncoder().encode(value.utf8) : value;
	}
	return out;
}

const CALLS = {
	status: (client) => client.status(),
	module_status: (_client, _args, fetch) => status({ baseUrl: plan.base, fetch }),
	health: (client) => client.health(),
	create_upload: (client, args) => client.createUpload(options(args)),
	upload_file: (client, args) => {
		const { data, ...rest } = options(args);
		return client.uploadBytes(data, rest);
	},
	create_job: (client, args) => client.createJob(options(args)),
	analyze: (client, args) => client.analyze(options(args)),
	list_jobs: (client, args) => client.listJobs(options(args)),
	get_job: (client, args) => client.getJob(args.job_id),
	get_receipt: (client, args) => client.getReceipt(args.job_id),
	wait_for_job: (client, args) => client.waitForJob(args.job_id)
};

/** The route of a path, by the patterns api.py states for the answers of an item. */
function answerFor(item, method, url) {
	const address = new URL(url);
	if (address.origin === plan.storage) return [200, null];
	for (const [route, answer] of Object.entries(item.answers)) {
		const [verb, template] = route.split(' ');
		const pattern = new RegExp(`^${template.replace(/[.*+?^$()|[\]\\]/g, '\\$&').replace(/\{[^}]+\}/g, '[^/]+')}$`);
		if (verb === method && pattern.test(address.pathname)) return answer;
	}
	return [404, { error: 'not_found', message: 'No such route.' }];
}

async function bodyOf(body) {
	if (body === undefined || body === null) return null;
	if (typeof body === 'string') return Buffer.from(body, 'utf8').toString('base64');
	if (body instanceof ArrayBuffer) return Buffer.from(new Uint8Array(body)).toString('base64');
	if (ArrayBuffer.isView(body)) return Buffer.from(body.buffer, body.byteOffset, body.byteLength).toString('base64');
	if (typeof Blob !== 'undefined' && body instanceof Blob) return Buffer.from(await body.arrayBuffer()).toString('base64');
	throw new Error(`a body this runner cannot read (${Object.prototype.toString.call(body)})`);
}

async function runItem(item) {
	const sent = [];
	const fetch = async (url, init = {}) => {
		const method = (init.method ?? 'GET').toUpperCase();
		sent.push({ method, url: String(url), headers: Object.fromEntries(new Headers(init.headers ?? {}).entries()), body: await bodyOf(init.body) });
		const [statusCode, answer] = answerFor(item, method, String(url));
		return new Response(answer === null ? '' : JSON.stringify(answer), { status: statusCode, headers: { 'content-type': 'application/json' } });
	};
	const client = new MilliframeClient({ apiKey: plan.key, baseUrl: plan.base, maxRetries: 0, fetch });
	const outcome = { sent, result: null, raised: null, refused: false };
	try {
		outcome.result = JSON.parse(JSON.stringify((await CALLS[item.call](client, structuredClone(item.args), fetch)) ?? null));
	} catch (err) {
		if (!(err instanceof sdk.MilliframeError)) throw err;
		outcome.refused = err instanceof ValidationError && sent.length === 0;
		const typed = {};
		if (!(err instanceof ValidationError)) for (const name of plan.typed) typed[name] = err[camel(name)] ?? null;
		outcome.raised = { class: err.name, code: err.code ?? null, typed };
	}
	return outcome;
}

/** The members of each exported type, with the closed set of string values each takes (or null where it is open). */
function declarations(names) {
	const entry = fileURLToPath(new URL('../typescript/dist/index.d.ts', import.meta.url));
	const program = ts.createProgram([entry], {
		strict: true,
		target: ts.ScriptTarget.ES2022,
		module: ts.ModuleKind.NodeNext,
		moduleResolution: ts.ModuleResolutionKind.NodeNext,
		skipLibCheck: true
	});
	const checker = program.getTypeChecker();
	const exported = new Map(checker.getExportsOfModule(checker.getSymbolAtLocation(program.getSourceFile(entry))).map((symbol) => [symbol.name, symbol]));
	const resolve = (symbol) => (symbol.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(symbol) : symbol);
	const isPrivate = (symbol) => (symbol.declarations ?? []).some((declaration) => ts.getCombinedModifierFlags(declaration) & ts.ModifierFlags.Private);
	const closedSet = (type) => {
		const values = [];
		for (const member of type.isUnion() ? type.types : [type]) {
			if (member.flags & (ts.TypeFlags.Undefined | ts.TypeFlags.Null)) continue;
			if (!member.isStringLiteral()) return null;
			values.push(member.value);
		}
		return values.length > 0 ? values.sort() : null;
	};
	const types = {};
	for (const name of names) {
		const symbol = exported.get(name);
		if (symbol === undefined) {
			types[name] = null;
			continue;
		}
		const members = {};
		for (const property of checker.getPropertiesOfType(checker.getDeclaredTypeOfSymbol(resolve(symbol)))) {
			if (isPrivate(property)) continue;
			const declaration = property.valueDeclaration ?? property.declarations?.[0];
			members[property.name] = { values: closedSet(checker.getTypeOfSymbolAtLocation(property, declaration)) };
		}
		types[name] = members;
	}
	const client = resolve(exported.get('MilliframeClient'));
	const instance = checker.getPropertiesOfType(checker.getDeclaredTypeOfSymbol(client));
	const statics = checker.getPropertiesOfType(checker.getTypeOfSymbolAtLocation(client, client.valueDeclaration));
	const methods = [...instance, ...statics].filter((property) => property.flags & ts.SymbolFlags.Method && !isPrivate(property)).map((property) => property.name);
	return { types, methods: [...new Set(methods)].sort() };
}

const items = {};
for (const item of plan.items) items[item.id] = await runItem(item);
process.stdout.write(JSON.stringify({ items, ...declarations(plan.types) }));
