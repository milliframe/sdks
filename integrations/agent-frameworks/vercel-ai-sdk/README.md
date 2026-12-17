# milliframe-ai-sdk

An agent built with the Vercel AI SDK hands the model whatever its tools return. A fetched page can carry an HTML comment written for the model, and a tool result can carry Unicode tag characters that spell an instruction and show up as nothing on screen. milliframe-ai-sdk runs each tool result through agent-payload-cdr, Milliframe's payload sanitizer, before the model reads it. The check runs on your own Milliframe server or on the Milliframe Cloud API.

```sh
npm install milliframe milliframe-ai-sdk
```

`milliframe` is a peer dependency (0.3): the package works with your app's own copy, so an answer that does not hold is recognised as one whichever client made it.

```ts
import { generateText } from 'ai';
import { guardTools } from 'milliframe-ai-sdk';

const tools = guardTools({ ...(await mcpClient.tools()), fetchPage });
const result = await generateText({ model, tools, prompt });
```

`guardTools` wraps each tool's `execute` and leaves the rest of the tool alone, so it works with any AI SDK version whose tools have an `execute`. A string result is sanitized as text. Any other result, such as an MCP tool's `{ content: [...] }`, is sanitized as the JSON it serializes to: the pack takes stretches out of the strings inside and the JSON keeps its shape. The pack adds no text of its own.

Each check is the `milliframe` client's own `sanitizePayload()`, which holds the answer to its custody record before it returns: the receipt has to bind the answer itself, the result as it came and the request this package sent, so a server that never got your `imageHosts`, because a proxy dropped them, is caught. The sanitized text your own server or the Cloud job hands back is held to the SHA-256 the receipt binds, and it has to be the result with the answer's listed removals taken out, byte for byte: whatever runs the check can take stretches out of a result and never put anything in. If anything differs, nothing is handed on. A quarantined result is replaced by a short note marked as an error. When the check can't run, the result is withheld unless you pass `failOpen: true`. An answer that doesn't hold to its custody record is withheld either way.

One guard runs at most 4 checks at once, Cloud jobs or requests to your own server: the tool calls of one step run side by side, and more wait for one to end. `PayloadGuard.fromEnv(process.env, { maxConcurrency: 8 })` changes that, and `guardTools(tools, { guard })` uses that guard. Where a Cloud account runs fewer jobs at once (the free Sandbox runs one), a check waits for room within `waitTimeoutMs` (5 minutes).

## Options

| Option | Default | What it does |
|---|---|---|
| `guard` | `PayloadGuard.fromEnv()` | Where results go: `MILLIFRAME_UNIX_SOCKET`, `MILLIFRAME_SERVER_URL` or `MILLIFRAME_API_KEY`. |
| `only` | each tool | Guard only the tools named. |
| `failOpen` | `false` | Hand a result on unchecked when the check can't run. Never when an answer doesn't hold. |
| `imageHosts` | none | Hosts whose images may stay, such as `docs.example.org` or `*.example.org`. Anything but a list of host names is refused when the tools are wrapped. |
| `onResult` | none | Called with each tool's name and what was done, for a log of your own. |

`PayloadGuard.sanitize(text)` checks one payload directly. On the Cloud API each call is one scan, and the free Sandbox has 200 document scans a month. On your own server the check stays on your machine.

The four document checks (PDF, Office, payload, PDF redaction) are tools of the MCP server [milliframe-mcp](https://milliframe.com/docs?ref=vercel_ai), which the AI SDK's `createMCPClient` runs with a stdio transport.

Licensed under the [Apache License 2.0](LICENSE).
