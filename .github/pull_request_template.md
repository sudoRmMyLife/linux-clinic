## What this changes

<!-- One check, one fix, or one improvement per PR keeps review fast. -->

## Checklist

- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes
- [ ] `cargo test --workspace` passes
- [ ] New behavior has a test that proves it, including the undo path for any new fix
- [ ] Docs updated where relevant (README, CHECKS.md catalog, CHANGELOG under Unreleased, docs/clinic.1 for CLI changes)
- [ ] JSON output changes follow docs/JSON.md (additive with a serde default, contract tests and the contract page updated together; breaking changes bump `schema_version`)
- [ ] No fix deletes outright: trash with restore metadata, preview first, permanent steps warn and ask
