# milliframe

The Python client for [Milliframe](https://milliframe.com): compact specialist models for video,
audio, image, and document analysis behind one API.

**The API is not open yet.** No key is issued and no model can be called. This first release
(`0.0.1`) does one thing: it asks the API whether it is open.

```sh
pip install milliframe
```

```python
import milliframe

state = milliframe.status()
print(state.status, state.open)  # "not_open" False, until the API opens
print(state.message)
```

`status()` makes one `GET` request to `https://api.milliframe.com/v1/status`. It sends nothing about
you beyond what any HTTP request carries, needs no key, and has no dependencies. It raises
`milliframe.MilliframeError` if the API cannot be reached.

## Planned client interface

When the API opens, this package becomes the full Python client across free local `Apache-2.0`
`Nano`, hosted Cloud API (**100% Zero Training on Customer Uploads**), and self-hosted
`--network=none` containers — using the same call signature, single or stacked models
(`model="pii-video"`, optional version pinning `model="pii-video@2027.01"`, or `models=[...]`),
and selectable outputs (`output="media"|"json"|"both"`). Models, prices, and docs are on
[milliframe.com](https://milliframe.com).

Need custom classes or private fine-tuning on your own data? We train isolated, customer-scoped
builds under a separate agreement (your data never touches shared models and is deleted after
delivery): [contact us](https://milliframe.com/contact?topic=custom_model&ref=pypi_milliframe).

Licensed under the Apache License, Version 2.0.
