# service-openbao-tracekit

An OpenBao secrets engine that implements the [Tracekit](https://github.com/Cygnux-Labs/Tracekit) signer in pure Go.
It fails closed: any engine error, timeout or denial means the call does not run.

Status: early. Pinned to Tracekit tag v1.4.2 (RPC 15 to 19). Not a drop-in replacement yet.

Done and measured (`go run ./cmd/frontier`, no arguments):

- Strict parse and RFC 8785 canonicalisation, reusing the upstream independent Go verifier, against the published vectors.
- Record signing, the RFC 6962 tree and C2SP checkpoints with cosignatures, byte for byte against the upstream vectors.
- The `rpc` path (one string field, raw reply), `hello`, `register_run`, `decide`, `complete` and `close_run`, with a default-deny policy.
- Identity from Bao's entity id, checked through a real dev server. Frames cannot name their own caller or principal.
- `tkbao-proxy`: maps the client's `POST /v2/rpc` onto the engine and returns no frame on any Bao failure.
- A stored allow list (operator-written, default deny), `approval_consume` for allowed calls, and `approval.refused` records, checked by the real v1.4.2 client.
- `policy_hash` on every decision, and `attempt` binding.
- `.tkb` export for a closed run, accepted by upstream `tracekit verify --trust`, with a tamper test that fails at the edited record.
- One storage transaction per request, with a measured worst-case state layout.
- An operator token pulls a closed run's `.tkb` over real Bao (agent token gets 403) and upstream verify accepts it.
- `tkbao-fetch`: fetch, verify offline, save only if verified.
- Parallel agents on one engine keep both chains; a second writer on the same storage is refused, not allowed to overwrite.
- A fake Hermes agent through the proxy against a dev Bao.

Not done: policy writes in the signed log, `approval_request`, `approval_decide` and `ask`, `approval_wait`, event-schema validation of every record, two first-starts on empty storage and real FDB conflicts, a production login method (userpass is test-only), and the cutover from the live signer. See `CHANGELOG.md` and `docs/shim.md`.

## Rules

- Every hash and signature message is computed from strictly parsed input, never from bytes Bao decoded or re-encoded.
- The engine never puts payloads in telemetry. OTel goes to AppSignal as digests and metrics only.
- Develop against a throwaway `bao server -dev` on another port, never a live vault.
- No tokens, secrets or vault paths in this tree.

License: MIT.
