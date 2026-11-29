// The built client against a small server on this machine: every answer it must read or refuse.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { after, before, test } from 'node:test';
import { BASE_URL, MilliframeError, VERSION, status } from '../dist/index.js';

const NOT_OPEN = { status: 'not_open', message: 'The API is not open yet.' };

/** What the server answers next, and what it was asked. */
let answer = { code: 200, body: JSON.stringify(NOT_OPEN) };
const seen = [];

const server = createServer((request, response) => {
	seen.push({ url: request.url, method: request.method, headers: request.headers });
	response.writeHead(answer.code, { 'content-type': 'application/json' });
	response.end(answer.body);
});
let base = '';

before(async () => {
	await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
	base = `http://127.0.0.1:${server.address().port}`;
});
after(() => new Promise((resolve) => server.close(resolve)));

const reply = (code, body) => {
	answer = { code, body: typeof body === 'string' ? body : JSON.stringify(body) };
};

test('not open', async () => {
	reply(200, NOT_OPEN);
	assert.deepEqual(await status({ baseUrl: base }), { ...NOT_OPEN, open: false });
});

test('open', async () => {
	reply(200, { status: 'ok', message: 'The API is open.' });
	assert.equal((await status({ baseUrl: base })).open, true);
});

test('asks one address, with a plain GET', async () => {
	reply(200, NOT_OPEN);
	seen.length = 0;
	await status({ baseUrl: base + '/' });
	assert.equal(seen.length, 1);
	assert.equal(seen[0].url, '/v1/status');
	assert.equal(seen[0].method, 'GET');
	assert.equal(seen[0].headers.accept, 'application/json');
});

test('extra fields are ignored', async () => {
	reply(200, { ...NOT_OPEN, later: 1 });
	assert.deepEqual(await status({ baseUrl: base }), { ...NOT_OPEN, open: false });
});

test('an error code is an error', async () => {
	for (const code of [404, 500, 503]) {
		reply(code, { error: 'x', message: 'y' });
		await assert.rejects(status({ baseUrl: base }), (error) => {
			assert.ok(error instanceof MilliframeError);
			assert.match(error.message, new RegExp(`HTTP ${code}`));
			return true;
		});
	}
});

test('not JSON is an error', async () => {
	reply(200, '<html>hello</html>');
	await assert.rejects(status({ baseUrl: base }), /did not answer with JSON/);
});

test('JSON without a status is an error', async () => {
	for (const body of [{}, { status: 'ok' }, { status: 1, message: 'x' }, ['not_open'], 'ok', null]) {
		reply(200, JSON.stringify(body));
		await assert.rejects(status({ baseUrl: base }), /without a status/);
	}
});

test('nothing listening is an error', async () => {
	const probe = createServer();
	await new Promise((resolve) => probe.listen(0, '127.0.0.1', resolve));
	const free = probe.address().port;
	await new Promise((resolve) => probe.close(resolve));
	await assert.rejects(
		status({ baseUrl: `http://127.0.0.1:${free}`, timeoutMs: 2000 }),
		(error) => error instanceof MilliframeError && /could not be reached/.test(error.message)
	);
});

test('only http addresses', async () => {
	for (const baseUrl of ['file:///etc', 'ftp://example.com', 'api.milliframe.com']) {
		await assert.rejects(status({ baseUrl }), /not an http or https address/);
	}
});

test('another fetch can be passed in', async () => {
	const calls = [];
	const got = await status({
		fetch: async (url) => {
			calls.push(String(url));
			return new Response(JSON.stringify(NOT_OPEN));
		}
	});
	assert.deepEqual(calls, ['https://api.milliframe.com/v1/status']);
	assert.equal(got.open, false);
});

test('the default address', () => {
	assert.equal(BASE_URL, 'https://api.milliframe.com');
});

test('one version in both places', async () => {
	// The version is written in the source and in package.json: they must agree.
	const manifest = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
	assert.equal(VERSION, manifest.version);
});
