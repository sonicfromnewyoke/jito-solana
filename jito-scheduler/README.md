# jito-scheduler

The validator's block packing outside the validator, on its scheduler bindings: Agave's greedy
scheduler for transactions and BundleStage's rules for bundles. It signs in to the block engine
as the validator, on the endpoint the validator's BlockEngineStage would have picked, and sets the
validator's shredstream receiver to that endpoint's. It verifies the signatures it receives (the
validator's bindings workers do not) and runs the tip crank before a slot's bundles. It builds and
signs the crank itself, with the block engine's fee info, from the validator's `getIdentity`,
`validatorAdmissionTicketStatus` and `getAccount` admin RPC methods. `getAccount` answers only
once the leader bank has Jito's atomic batches enabled, so the crank and the bundles behind it
wait for a bank that is never replaced, as the validator's own crank did.

## Run

```
agave-validator --ledger /mnt/ledger --enable-scheduler-bindings ...
jito-scheduler --ledger /mnt/ledger --block-engine-url https://<block-engine> \
  --tip-payment-program-pubkey <PUBKEY> --tip-distribution-program-pubkey <PUBKEY> \
  --merkle-root-upload-authority <PUBKEY> [--commission-bps <BPS>]
```

The validator takes no block engine flags: the scheduler owns the block engine session, and two
sessions under one identity are not supported. The scheduler reads the identity, the vote account
and the accounts the tip crank needs from `<ledger>/admin.rpc`, sets the shredstream receiver
there, and signs in again when the identity changes; it attaches through
`<ledger>/scheduler_bindings.ipc`.

Start it alongside the validator, in any order. It follows the validator's identity, attaches
once the validator and the block engine session are up, stays attached while the block engine
session reconnects, and re-attaches by itself after the validator restarts.

It reports these datapoints the validator no longer sends, under the validator's identity, to
`SOLANA_METRICS_CONFIG` as the validator does:

- `bundle_stage-loop_stats`: `num_bundles_received`, `num_packets_received`,
  `newly_buffered_bundles_count`, `current_buffered_bundles_count`,
  `current_buffered_packets_count`, `cost_model_buffered_bundles_count`, `num_bundles_dropped`,
  `num_bundles_cleared`, the six `num_bundles_dropped_*` reasons, `bundle_lock_errors`,
  `bundles_processed`, `bundles_failed`, `bundles_retried`.
- `block_engine_stage-stats`: `num_bundles`, `num_empty_bundles`, `num_bundle_packets`,
  `num_packets`, `num_empty_packets`.
- `block_engine_stage-connect`: tag `type` (`autoconfig` or `direct`), `count`.
- `block_engine_stage-autoconfig`: `regioned_count`, `endpoints_count`, `best_endpoint_url`,
  `best_endpoint_latency_us`, `count`.
- `block_engine_stage-autoconfig_ping`: tag `method`, `endpoint`, `latency_us`, `sample`.
- `block_engine_stage-autoconfig_error`: tag `type` (`proxy_err`, `probe`, `probe_request`,
  `probe_timeout`, `shredstream_resolve`), `url` (`address` for `shredstream_resolve`), `count`,
  `err`.

The validator's other block engine and bundle datapoints are not sent:
`block_engine_stage-tokens_generated`, `block_engine_stage-connected`,
`block_engine_stage-refresh_access_token`, `block_engine_stage-proxy_error`,
`block_engine_stage-block_builder_pubkey_parse_error`, `block_engine_stage-connect` of type
`closed_connection`, the loop stats' `receive_and_buffer_bundles_elapsed_us`,
`process_buffered_bundles_elapsed_us` and `tip_programs_error`, `bundle_sigverify_stage`, and the
`banking_stage_worker_*` datapoints with id `bundle_stage`.

## Arguments

As `parse` in `src/main.rs` reads them, with their defaults. "Validator's flag" means the
validator's flag of the same name and meaning; pass the validator's value.

- `--ledger DIR`, required: the validator's ledger directory, used only to find
  `admin.rpc` and `scheduler_bindings.ipc`; nothing in it is opened.
- `--block-engine-url URL`, required: the block engine entrypoint. Validator's flag; the
  validator no longer takes it.
- `--disable-block-engine-autoconfig`, off: connect to the global endpoint instead of the
  lowest-RTT region. Validator's flag; the validator no longer takes it.
- `--trust-block-engine-packets`, off: skip signature checks on block engine packets; bundles
  are always checked and `--filter-keys` still applies. Validator's flag; the validator no
  longer takes it.
- `--tip-payment-program-pubkey PUBKEY`, required: the tip payment program. Validator's flag;
  the validator keeps it for BAM.
- `--tip-distribution-program-pubkey PUBKEY`, required: the tip distribution program.
  Validator's flag; the validator keeps it for BAM.
- `--merkle-root-upload-authority PUBKEY`, required: the merkle root upload authority.
  Validator's flag; the validator keeps it for BAM.
- `--commission-bps BPS`, 0: the commission on tips in basis points, a u16, written into each
  epoch's tip distribution account. Validator's flag (required there when voting); the
  validator keeps it for BAM.
- `--block-production-num-workers N`, 4: transaction workers, and one for bundles. Validator's flag.
- `--check-workers N`, 2: check workers.
- `--block-production-pacing-fill-time-millis MS|disabled`, 350: paces transactions over the
  slot's first MS milliseconds; bundles are not paced. Validator's flag; the validator still
  takes it but paces no external scheduler.
- `--filter-keys PUBKEY...`, none: drops TPU transactions and bundles that touch these
  accounts, directly or through a lookup table; the tip payment program is always added.
  Validator's flag; the validator still takes it but filters no external scheduler.

The three tip flags have no defaults: the crank creates the epoch's tip distribution account
with them.

## Without it

The validator packs transactions itself, but no bundle reaches it and the tip programs are not
cranked.

## Limits

After `agave-validator manage-block-production`, or a banking worker exit that triggers the
validator's `cycle_threads_fallback`, the validator packs on its internal scheduler without bundles
until jito-scheduler is restarted.
