# Proposed WIT-14 observation preparation

This is the original design input. The route is now implemented by WIT-14;
the generated FastAPI OpenAPI document is authoritative for its current contract.

Proposed boundary: `POST /internal/captures/{storageKey}/observations`, called
by Spring Boot with the existing internal Bearer token. `storageKey` is a
server-generated UUID filename ending in `.pcap` or `.pcapng`. The JSON body
would contain `expectedSizeBytes` (positive integer), `expectedSha256`
(64 hex characters), and `expectedModelVersion` (nonempty string), all
obtained from trusted backend state. The engine would verify capture integrity
and model compatibility, then return `modelVersion` and an array of
`Observation` objects with unique `observationId`, nonnegative unique
`flowIndex`, and finite numeric `features` matching the selected manifest.
Optional network metadata would need corresponding Java
`AnalysisResultService.Observation` support. No browser-supplied storage path
or partial observations are accepted.

Example request body:

```json
{"expectedSizeBytes":2048,"expectedSha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","expectedModelVersion":"approved-model-v1"}
```

Example complete response for an illustrative two-feature manifest:

```json
{"modelVersion":"approved-model-v1","observations":[{"observationId":"flow-000000","flowIndex":0,"features":{"flow_duration":1.25,"tot_fwd_pkts":3}}]}
```

The implemented WIT-14 route adds `totalObservations` to the response, rejects
empty flow batches, propagates optional network metadata, and returns safe
structured error codes. See the generated FastAPI OpenAPI document for details.
