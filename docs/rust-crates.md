# Rust crates in alertr

## alertr

Converts a Detectr finding into a versioned alert in PostgreSQL or Elasticsearch. Use it when publishing findings to the alert catalogue.

Library target `alertr`. Executable `alertr`. [Manifest](https://github.com/f1b0-gh/alertr/blob/9229984dbaebd5694fd1c5451aa0c201b3cc2f1b/Cargo.toml) · [Library source](https://github.com/f1b0-gh/alertr/blob/9229984dbaebd5694fd1c5451aa0c201b3cc2f1b/src/lib.rs) · [Command source](https://github.com/f1b0-gh/alertr/blob/9229984dbaebd5694fd1c5451aa0c201b3cc2f1b/src/main.rs) · [User guide](https://github.com/f1b0-gh/alertr/blob/9229984dbaebd5694fd1c5451aa0c201b3cc2f1b/README.md)

## alertr-foundation-executor

Forwards one admitted ticket lookup per WASI 0.3 invocation. The host supplies the lookup capability.

Library target `alertr_foundation_executor`. [Manifest](https://github.com/f1b0-gh/alertr/blob/9229984dbaebd5694fd1c5451aa0c201b3cc2f1b/capabilities/change-ticket/executor/Cargo.toml) · [Library source](https://github.com/f1b0-gh/alertr/blob/9229984dbaebd5694fd1c5451aa0c201b3cc2f1b/capabilities/change-ticket/executor/src/lib.rs)

## alertr-handoff

Passes immutable stream payloads to an installed Alertr executable. Configure that executable before calling the handoff client.

Library target `alertr_handoff`. [Manifest](https://github.com/f1b0-gh/alertr/blob/9229984dbaebd5694fd1c5451aa0c201b3cc2f1b/crates/alertr-handoff/Cargo.toml) · [Library source](https://github.com/f1b0-gh/alertr/blob/9229984dbaebd5694fd1c5451aa0c201b3cc2f1b/crates/alertr-handoff/src/lib.rs)

## detectr-triage-guest

Applies the reference triage policy to a finite input. The host executes any tools the policy requests.

Executable `detectr-triage-guest`. [Manifest](https://github.com/f1b0-gh/alertr/blob/9229984dbaebd5694fd1c5451aa0c201b3cc2f1b/capabilities/triage/guest/Cargo.toml) · [Command source](https://github.com/f1b0-gh/alertr/blob/9229984dbaebd5694fd1c5451aa0c201b3cc2f1b/capabilities/triage/guest/src/main.rs)
