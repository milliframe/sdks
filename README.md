# Milliframe SDKs

Official `Apache-2.0` Python (`milliframe` on PyPI) and JavaScript/TypeScript (`milliframe` on npm) clients for [Milliframe](https://milliframe.com): compact specialist models for video, audio, image, and document analysis behind one API.

**The API is not open yet.** Release `0.0.1` checks whether the API is open (`status()`). When the API opens, these packages become the full clients, with public workflow adapters living under `integrations/`.

```text
python/        Python package (`milliframe` on PyPI)
typescript/    JavaScript/TypeScript package (`milliframe` on npm)
integrations/  Public workflow adapters (added when the API opens)
```

## Current release (`0.0.1`)

`status()` makes one `GET` request to `https://api.milliframe.com/v1/status` and returns the status string, message, and whether the API is open. It needs no API key, has zero runtime dependencies, and sends nothing beyond the request itself. If the API cannot be reached or returns anything other than a valid status payload, it raises or rejects with `MilliframeError`.

## Planned client interface

When the API opens, both SDKs share one interface across free local `Apache-2.0` `Nano`, browser execution, hosted Cloud API (**100% Zero Training on Customer Uploads** — never trains on your files, free or paid), and self-hosted `--network=none` containers:

- **One-line upgrade from free `Nano` to `Pro`:** Identical call signature and response structure when switching from local `Nano` to hosted Cloud or self-hosted `--network=none` deployments:
  ```python
  from milliframe import Client

  client = Client(runtime="local_nano")               # Free Apache-2.0 baseline
  # client = Client(base_url="http://localhost:8080") # Switch to self-hosted --network=none Pro
  result = client.analyze(file="clip.mp4", model="pii-video", output="both")
  ```
- **Single or stacked models, version pinning & selectable outputs:** Pass `model="pii-video"` (or pin a release with `model="pii-video@2027.01"`), or run multiple models on one pass with `models=["pii-video", "hand-pose-3d"]`. Choose `output="media"|"json"|"both"`. Self-hosted `--network=none` runs return a SHA-256 custody digest; the hosted Cloud API returns a signed receipt.
- **Browser & offline local execution:** The JavaScript/TypeScript package runs supported models directly in Chrome, Safari, and Firefox with zero media uploads, alongside Node 18+ server support.

## Custom training & private fine-tuning

Need custom classes, domain adaptation, or a bespoke model trained on your own data? We train private, customer-scoped builds under a separate agreement in an isolated environment — your data never enters our shared models and is deleted after delivery. [Contact us](https://milliframe.com/contact?topic=custom_model&ref=github_sdks).

## Test and verify

Run all checks from the repository root:

```sh
make check
```

Or run each package directly:

```sh
cd python
PYTHONPATH=src python3 -m unittest discover -s tests
```

```sh
cd typescript
npm install
npm test
npm pack --dry-run
```

Tests run against a local loopback server and never call the live API. To test against another server, pass `base_url` (Python) or `baseUrl` (TypeScript).

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Each package also includes a copy of the license.
