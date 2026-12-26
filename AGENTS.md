# Agent rules for gwz-crates

- Read `README.md` first; run every command under "Checks" before reporting.
- Before adding a capability, look in `capabilities.toml`: one owner each. A new crate needs a row there and in the `CRATES` table of `scripts/check.py`.
- A limit is a stop, not a target. Do not raise one, or add an exception to a check, without the operator.
- No globals or thread-locals. No unsafe code outside `gwz-process` and `gwz-winauth` (the calls to Windows that sign-in and the machine proxy need), and there only system calls that no safe crate offers, each with a `SAFETY` comment. Never depend on gwz-core.
- `cfg` only inside `cfg_if!` or on a braced module. Every control-flow body is braced.
- No production code under `tests/`. Every public item has a doc comment. Add nothing "for later".
