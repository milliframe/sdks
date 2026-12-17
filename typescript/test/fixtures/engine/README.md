# Engine output, byte for byte

What the Milliframe engine wrote, kept as it wrote it, so that both SDKs are held to real answers and not to documents
written by hand. Every event here holds floats written as `1.0` inside its deterministic result, which is what
`outputs_sha256.result` binds and what `JSON.parse` reads as `1`.

| File | What it is |
|---|---|
| `doc-forensics.event.json` | `mf analyze` over the doc-forensics pack's golden input (a tampered invoice PDF) |
| `office-forensics.event.json` | the same over the office-forensics pack's golden input (an email with a hidden order) |
| `agent-payload-cdr.event.json` | the same over the agent-payload-cdr pack's golden input (an MCP tool result with injected text) |
| `doc-redact.event.json` | the same over the doc-redact pack's golden input (a release with identifiers) |
| `doc-redact.job.json` | a finished doc-redact batch job (`mf-server --oneshot` over a local spool, no `output` stated, so `both`) |
| `doc-redact.job.events.jsonl` | that job's events file |
| `doc-redact.job.redacted.pdf` | the redacted PDF that job delivered under `structured_urls.redacted_pdf` |
| `answers.json` | each answer of a self-hosted server below: its input, query, `Accept` and `Content-Type`, and where it was sent options, its `model_options` and the packs the server mounted |
| `invoice-with-identifiers.pdf` | an input made for these answers: one page of Helvetica with an SSN, an IBAN, a card number and an email address |
| `tool-result-hidden-text.json` | an input made for these answers: an MCP tool result whose text hides an HTML comment and zero-width characters |
| `doc-redact.answer.multipart` | `mf-server` over a Unix socket, `POST /v1/analyze?models=doc-redact` with `Accept: multipart/form-data`: the event, then the redacted PDF |
| `doc-redact.answer.json` | the same request without `Accept`: the event alone, as every server answers in JSON |
| `agent-payload-cdr.answer.multipart` | the same for agent-payload-cdr: the event, then the sanitized message |
| `doc-forensics.answer.multipart`, `doc-forensics.answer.json` | the same for doc-forensics, which hands nothing on: the event alone, in parts and in JSON |
| `doc-redact-terms.answer.multipart`, `doc-redact-terms.answer.json` | doc-redact asked to cut out four terms in four scripts, a box written in whole numbers and two rules, in parts and in JSON. The terms reached the server in the header as the SDKs send them; no answer holds one, and the receipt binds their number |
| `doc-redact-unnamed.answer.multipart` | the same options with no model named, to a server that mounts doc-redact and then doc-forensics: the event lists the two packs by name, and its receipt binds them in the order they ran |
| `agent-payload-cdr.disarm-payload.json` | the agent-payload-cdr bundle's wasm32 build (`Mounted.disarm()`, mounted as a page mounts it) over `tool-result-hidden-text.json`, asked `{"model_options": {"agent-payload-cdr": {"input": "payload"}}, "models": ["agent-payload-cdr"]}`: one line, the event (`delivery_mode: browser_wasm`) and the sanitized message |
| `tool-pin.listing.json`, `tool-pin.json` | a tool listing, and the pin that bundle's `tool_pin()` wrote of it |
| `weights-getcwd.report.json` | the last answer that bundle's weight gate (`Window.audit()`) gave once it held a 67-byte pickle that imports `getcwd` and calls it: the report, sealed by its own `result_sha256` (the pickle is not kept here: a public repository holds no pickle) |

The packs are development bundles signed with the engine's public selftest key, the receipts are unsigned
(`signer_kind: none`), and the engine named itself `milliframe-engine 0.1.0` (`MF_ENGINE_BUNDLE`). In
`doc-redact.job.json` the `file://` addresses name a neutral folder in place of the one the job ran in: no receipt
binds an address, so every digest is the engine's own.

The answers came from a development `mf-server` on a Unix socket, with the same selftest packs, no receipt key and the
same `MF_ENGINE_BUNDLE`. The wasm32 answers came from the development builds of the bundles (`make wasm`), loaded in
Node.js with the same selftest packs; their events name the `.wasm` file's own SHA-256. `.gitattributes` keeps every file here as it was written, since an answer in parts holds both
kinds of line end.
