# Model review and data boundaries

Models are disabled unless the operator supplies identifiers. No automatic discovery, downloads or fallback to a remote model occur in the auditor. Start with **rules only**. Never configure a model without approval to process the projected data.

## Local setup

Run a local [Ollama chat endpoint](https://docs.ollama.com/api/chat) at `127.0.0.1:11434`. Use locally installed models that accept [structured output](https://docs.ollama.com/capabilities/structured-outputs). Check that your Ollama server does not route the selected names to a cloud backend.

```bash
da-config-dashboard --ollama-model llama3.2:latest --ollama-model qwen3:8b
da-config-audit benchmark --split holdout --limit 2 --ollama-model llama3.2:latest
```

The benchmark command explicitly opts into local model processing of the selected cases. Without model options all CLI checks work offline. The dashboard prompts for confirmation after showing the exact messages, independently of CLI options. Assistant mode includes rule results. Comparison mode omits matched rule IDs, labels, human notes and case descriptions. Settings are represented as categories within ordered scopes. The projection deliberately loses detail, so compare models on the same projection.

## Optional cloud integration

Only use a trusted workstation. Set `AUDITOR_API_KEY` in the server process environment through your secret manager. Launch with `--cloud-model MODEL_ID`. A server can be configured with the full HTTPS `AUDITOR_CLOUD_URL` of a compatible [Chat Completions endpoint](https://developers.openai.com/api/reference/resources/chat). The default is `https://api.openai.com/v1/chat/completions`. The client cannot choose an arbitrary endpoint. Redirects and ambient proxies are disabled. The endpoint must support JSON object responses and max_completion_tokens. No key is placed into a browser response, report or fixture.

The app never sends a raw file. It passes catalog conditions, known setting names, selected literal categories such as yes/no, file mode bits, and derived indicators. This can reveal operating policy. Check the preview and deployment permissions before every transfer. Calling a cloud API may be billable. Optional server variable `AUDITOR_RATES_JSON` maps each exact `cloud:MODEL_ID` to an array of two rates in USD per million input and output tokens. Rates are provided by the operator. Unknown cost is null. Estimates exclude special billing tiers and discounts.

## Review protocol

The preview is signed in memory. An explicit confirmation must accompany its unchanged messages and model. This check is not authentication. Run only on a trusted local machine with no untrusted clients. Results must conform to the response schema. Decisions are review or insufficient_context. Confidence is self-reported, not calibrated. Provider output is untrusted text. It cannot provide executable edits. The separate proposal button uses eight built-in, exact-line templates. Users can inspect a diff and accept text in the editor, then undo and recheck. Always test changes in isolation.

HTTP routes for local integration are GET `/api/health`, GET `/api/rules` and POST `/api/analyze`, `/api/batch`, `/api/history`, `/api/load`, `/api/delete`, `/api/compare`, `/api/export`, `/api/diff`, `/api/preview`, `/api/review`, `/api/proposal` and `/api/benchmark`. POST requires application/json and a loopback Host. The dashboard is local-only and does not provide account isolation.
