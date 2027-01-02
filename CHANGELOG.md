# Changelog

## 0.3.2

- Upgraded to Blood 0.0.30: `blood pkg update` moved the official
  `crypto` dependency pin in `package.lock` to
  `refs/tags/v0.0.30`, and the `vena` / `vena_http` dependencies
  moved to Vena v0.4.1 (`078c252`), which propagates `IoError`
  from `vena.queue_persist_push` and grants `.Scheduler` /
  `.Random` through `vena_http.serve` / `worker_loop`; both deps
  now declare `.Random` here and `vena_http` declares
  `.Scheduler`, so `blood check` passes (previously refused:
  unhandled `IoError` + ungranted `.Scheduler`). Linear-handle
  fixes that came with it: `close_test_ctx` now releases the
  `db_readers` sink, and `main` releases its db shares on every
  exit path and stops/joins the refiller task when serving ends.
  Tests: 19/19 on Blood 0.0.30.

- `encrypt` and `encrypt_vena1` now reject degenerate salt/nonce
  values fail-closed, before key derivation: all-zero, repeated
  byte or block, constant-difference progressions, too few
  distinct byte values, and a nonce copying the salt.
  `is_valid_salt` / `is_valid_nonce` / `is_valid_vena1_nonce`
  apply the same checks.
- The entropy pool refills: a background task tops it back up
  with fresh CSPRNG salt/nonce pairs whenever it runs low, so
  exhausting the pool no longer disables encryption until
  restart. Claims remain single-use (the delete under the pool
  lock is the atomic claim, including for refilled rows after
  claims burned on an empty pool), a refill entropy error mints
  nothing and is retried, and an empty pool still returns
  HTTP 500. Still pre-alpha and unaudited.

## 0.3.1

- Upgraded to Blood 0.0.29: `blood pkg update` moved the official
  `crypto` dependency pin in `package.lock` from
  `refs/tags/v0.0.28` to `refs/tags/v0.0.29`.
- Documented the Blood 0.0.29 requirement in the README and the
  Blood snippet, and added a CI workflow that installs the pinned
  Blood 0.0.29 release (checksum-verified) and runs the test suite.
