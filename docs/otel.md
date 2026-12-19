# OpenTelemetry instrumented AI usage

For a supervised OTLP/HTTP JSON/protobuf receiver with gzip, scoped enrollment and private durable buffering, see [continuous collection](continuous-collection.md). It requires an explicitly selected leaf instrumentation scope and does not expose native gRPC. The file importer described below remains available.

The local importer projects selected inference metadata from an OTLP/JSON trace export into the existing authenticated ingestion API. The evidence explorer can display those events even when the catalog cannot attribute a provider or model to a service. Enrollment and data storage use the deployed server's existing controls.

## Supported input

Use a regular UTF-8 file containing one OTLP trace request, or one complete request per line as emitted by the OpenTelemetry Collector file exporter. The entire input is validated before any HTTP request. The bounds are **8 MiB**, **10,000 spans**, and **1,024 attributes per resource or span**. JSON duplicate fields, nonfinite constants, conflicting span identities and malformed selected attributes reject the input. [OTLP JSON specification](https://opentelemetry.io/docs/specs/otlp/) · [Collector file exporter](https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/exporter/fileexporter)

This version selects explicitly `CLIENT` spans with `gen_ai.operation.name` equal to `chat`, `text_completion`, `embeddings` or `generate_content`. It accepts `gen_ai.provider.name` and the older `gen_ai.system` alias. If both appear, their values must agree. Returned model metadata takes precedence over requested model metadata. GenAI semantic conventions have **Development** status and require qualification against the deployed instrumentation version. [Current GenAI inference conventions](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/registry/spans/gen_ai.client.inference.md)

| Source field | Retained evidence |
|---|---|
| Resource `service.name` | Reported application label, requiring a bounded identifier |
| `traceId`, `spanId` | Deterministic event UUID derived from the pair; original identifiers are discarded |
| `endTimeUnixNano` | UTC event timestamp, truncated to microseconds |
| `gen_ai.provider.name` or `gen_ai.system` | Provider declared by the instrumentation |
| `gen_ai.response.model`, otherwise `gen_ai.request.model` | Source-reported model with `reported` provenance |
| `server.address` | Normalized DNS hostname where valid; IP addresses and URLs leave attribution unknown |
| `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens` | Nonnegative signed-64-bit counts, `reported` provenance; missing stays unknown and explicit zero stays zero |

Other resource and span attributes, events, prompts, completions, arbitrary span names, user identities, costs and trace links are discarded by the projection. No raw export is copied into the delivery queue or output. The original source file remains under the operator's retention controls. Disable content capture at the instrumentation or Collector where possible, before writing that export.

## Choose one instrumentation layer

`service.name` must be present on every supported inference span. If more than one producing service occurs in the file, select one with `--service`. Unsupported operations and nonclient spans are counted as skipped. An explicitly selected service must contain supported events.

The importer rejects nested inference spans within the selected service, including when a noninference parent lies between them. This avoids summing both an SDK wrapper and its child operation. Peer inference calls remain separate. If the instrumenter emits such nesting, export the intended layer upstream. A partial export can omit parents, and separate files can represent overlapping layers. Use one collector identity and private spool per consistent service layer and keep that selection stable over time.

Repeated copies of the same trace/span pair yield the same event UUID, including across JSONL records and files. Exact duplicates within one input are counted once. Conflicting retained metadata for that pair rejects the whole input. The server namespaces the UUID to the enrolled collector and handles retries through its normal event receipts. Changing collector identity creates a distinct source scope.

The event represents an instrumented operation observed by its source. It does not record operation status, independently verify provider/model identity or reconcile provider billing. Interrupted streams can report incomplete token totals. Cache, reasoning and modality token subsets are ignored, avoiding a second addition to the reported input/output totals. Usage outside the chosen instrumentation remains unobserved.

## Validate locally

Run from the installed project environment or the repository with its documented dependencies.

```bash
python -m shadai.collectors.otel \
  --file /private/telemetry/traces.jsonl \
  --collector-id app-inference \
  --service application-api \
  --dry-run
```

Dry-run prints only scanned, selected, duplicate and skipped counts. It requires no API key and makes no HTTP request. The synthetic fixture at `tests/fixtures/otel/inference.json` can be used to validate the input format. Its historical timestamp is intended for local validation.

## Enroll and import

In **Sources & coverage**, an administrator enrolls an immutable collector ID with the `instrumented` source. Store its one-time key in a private file using the existing collector enrollment procedure. The importer refuses shared legacy keys and credentials belonging to a different source or collector. Use a fresh trace export within the server's accepted event age. [Collector enrollment and recovery](collector-operations.md)

```bash
python -m shadai.collectors.otel \
  --file /private/telemetry/traces.jsonl \
  --collector-id app-inference \
  --service application-api \
  --api-url https://shadow-ai.example.invalid \
  --api-key-file /private/credentials/collector-key \
  --ca-file /private/credentials/organization-ca.pem \
  --spool-dir /private/queues/application-api
```

The API origin must use verified HTTPS. HTTP is available only on an explicit loopback development opt-in. Redirects are refused. Credentials are read through the existing private key-file checks and reverified after rotation. The server assigns the organization; the importer supplies no organization, site, user or catalog override.

The private queue binds the API endpoint and enrolled collector. Keep one consistent instrumentation service and layer per collector and queue, including when importing separate files. Defaults are **64 MiB**, **2,048 retained batches** and **seven days**, with expiry constrained by the server's accepted event age. Output reports pending and quarantined batches; a nonempty retained queue returns exit status `1`. A fully delivered or successful dry-run import returns `0`. Correct queue capacity, input age, enrollment or upstream service before replaying. An interrupted or partially delivered import can be repeated using the same collector and span identities.

```bash
python -m shadai.collectors.otel \
  --replay --collector-id app-inference \
  --api-url https://shadow-ai.example.invalid \
  --api-key-file /private/credentials/collector-key \
  --ca-file /private/credentials/organization-ca.pem \
  --spool-dir /private/queues/application-api
```

The file-import command does not start the separate [continuous OTLP/HTTP receiver](continuous-collection.md). No automatic SDK injection is installed. Schedule or operate the file export/import under your platform's existing process supervision. A gateway/SDK pilot should verify the intended service layer, repeated deliveries, provider and model claims, measured token coverage, privacy settings and final evidence in the console before wider rollout.
