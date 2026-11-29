# milliframe

The JavaScript and TypeScript client for [Milliframe](https://milliframe.com): compact specialist
models for video, audio, image, and document analysis behind one API.

**The API is not open yet.** No key is issued and no model can be called. This first release
(`0.0.1`) does one thing: it asks the API whether it is open.

```sh
npm install milliframe
```

```js
import { status } from 'milliframe';

const state = await status();
console.log(state.status, state.open); // "not_open" false, until the API opens
console.log(state.message);
```

`status()` makes one `GET` request to `https://api.milliframe.com/v1/status`. It sends nothing about
you beyond what any HTTP request carries, needs no key, and has no dependencies. It works in Node
18 and later and in the browser, and rejects with a `MilliframeError` if the API cannot be
reached.

## Planned client interface

When the API opens, this package becomes the full JavaScript/TypeScript client across browser
execution (zero uploads), hosted Cloud API (**100% Zero Training on Customer Uploads**), and
self-hosted `--network=none` containers — with a one-line switch from free `Apache-2.0` `Nano` to
`Pro`, single or stacked models (`model` / `models`, optional `model@YYYY.MM` pinning), and
selectable outputs (`output="media"|"json"|"both"`). Models, prices, and docs are on
[milliframe.com](https://milliframe.com).

Need custom classes or private fine-tuning on your own data? We train isolated, customer-scoped
builds under a separate agreement (your data never touches shared models and is deleted after
delivery): [contact us](https://milliframe.com/contact?topic=custom_model&ref=npm_milliframe).

Licensed under the Apache License, Version 2.0.
