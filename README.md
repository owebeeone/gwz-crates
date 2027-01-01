# gwz-crates

Small crates under GWZ's remote access. Each builds and tests alone.

| Crate | Owns | Must not own | Line limit |
|---|---|---|---:|
| `gwz-git-url` | Deciding what kind of address a Git remote is | Any I/O; rewriting between SSH and HTTPS | 400 |
| `gwz-connect` | The seam: connector and exchange, call context (cancel, deadline), failure kinds, and waiting for a future under a call's context, no runtime | Any protocol or credential; any runtime | 500 |
| `gwz-connect-testkit` | For tests only: the contract every connector must pass, and a scripted connector | Anything a program ships | 700 |
| `gwz-process` | Starting, containing, stopping and reaping every child process | What the child is for | 1,000 |
| `gwz-credentials` | Getting a user name and password from Git's credential helpers, and keeping an answer in memory for one command; which SSH keys to offer, from an agent or a key file, and signing with them | Using them; storing them (nothing goes to a disk or a helper, nothing outlives the command); any protocol; `ssh_config` | 1,500 |
| `gwz-ssh` | Reaching a remote over SSH: host key, sign-in, running Git's service, and the settings that every GWZ program uses for it | Options of a program; `ssh_config`; Git's own protocol | 2,500 |
| `gwz-http` | Reaching a remote over HTTPS and HTTP: connecting, directly or through a proxy, the server's certificate, signing in with a user name and password or the user's Windows session, redirects, Git's smart HTTP, and the settings that every GWZ program uses for it | Options of a program; Git's own protocol and configuration; a credential helper for a proxy (none is asked) | 3,000 |
| `gwz-proxy` | Which proxy serves a host, by Git's rules: of Git's configuration, the environment or Windows | Reaching it; reading Git's configuration | 300 |
| `gwz-winauth` | The calls to Windows that are unsafe: reading the machine's proxy, and each step of a sign-in with the user's session | What a caller makes of an answer | 300 |
| `gwz-wire` | One call of the core in a process of its own: its request, events and answer, and the seam, over two pipes | What a request means; starting the process; which remotes a core may have | 1,000 |
| `gwz-pool` | Keeping and lending connections: which one to use, wait for, open or retire | What a connection is; sockets, threads, time | 1,000 |

Dependencies point one way, and nothing here depends on gwz-core:

```
gwz-git-url  <-  gwz-connect  <-  later crates  <-  gwz-core, gwz-cli, gwz-py
```

`gwz-pool` uses `gwz-connect`. `gwz-connect` uses `gwz-git-url`, not the reverse. `gwz-connect-testkit` uses
both and is only ever a dev-dependency. `gwz-process` uses `gwz-connect`. It and
`gwz-winauth` are the only crates with `unsafe` code. `gwz-credentials` uses `gwz-connect` and
`gwz-process`. `gwz-winauth` uses nothing here. `gwz-proxy` uses `gwz-connect`, `gwz-git-url` and `gwz-winauth`. `gwz-ssh` uses `gwz-git-url`, `gwz-connect`, `gwz-pool`,
`gwz-process` and `gwz-credentials`, whose feature `agent` it turns on. Only that feature and
`gwz-ssh` bring in an SSH library: without them no program links one. `gwz-http` uses
`gwz-git-url`, `gwz-connect`, `gwz-pool`, `gwz-process`, `gwz-credentials`, `gwz-proxy` and `gwz-winauth`;
only it brings in an HTTP and a TLS library. `gwz-wire` uses `gwz-connect` and `gwz-git-url`.

## Checks

Rust 1.95.0 (`rust-toolchain.toml`) and Python 3.11 or later.

```
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
python3 scripts/check.py
python3 scripts/test_check.py
```

`scripts/check.py` checks capability ownership (`capabilities.toml`), allowed
dependencies and size limits (the `CRATES` table in the script), no globals or
thread-locals, process starts only in `gwz-process`, the `cfg` rule, and copied
functions. To also look for copies of these crates' functions elsewhere, name
the paths: `python3 scripts/check.py ../gwz-core`.

`.github/workflows/publish.yml` publishes what crates.io does not have yet; it is started by hand.
A crate that changes after it was published needs a new version, here and where it is required.
