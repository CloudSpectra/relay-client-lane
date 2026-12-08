# client-lane

Lends a Linux, macOS or Windows machine to a remote test session for the length of one
GitHub Actions job.

The job starts a loopback command agent, opens an SSH reverse forward to a rendezvous host
the session controls, and waits. **Everything the machine then does arrives at run time
over that forward.** This repository holds no knowledge of the session: no URLs, no
filenames, no ports, no product.

## Why it exists

Some software can only be tested on a real machine of each kind -- one that can install a
kernel driver, take over the default route and rewrite policy tables -- and must then be
thrown away. Renting three such machines per test run is expensive; Apple silicon
especially so. GitHub-hosted runners are free and unlimited on public repositories, and
disposable by construction.

## Running it

`workflow_dispatch` only, which requires write access. Inputs:

| input | meaning |
|---|---|
| `session` | opaque id; selects the repository secret `LANE_<session>` |
| `platforms` | comma-separated `linux`, `macos`, `windows` |
| `timeout_minutes` | upper bound on how long the machine is held |
| `correlation` | echoed into the run name so the caller can find this run |

The secret `LANE_<session>` is a single base64 line describing the rendezvous: the
host and SSH port to dial, the reverse-forward port pair, a bearer token for the agent, and
the private key for the forward. The caller writes it immediately before dispatching and
deletes it as soon as the agent answers.

## The agent

`agent/cs_exec_agent.py` binds `127.0.0.1` and answers:

| endpoint | what it does |
|---|---|
| `POST /exec` | run a command; optionally detached |
| `POST /probe` | is anything listening on a loopback port |
| `POST /resolve` | resolve a name through the machine's own resolver |
| `POST /health` | platform, architecture, scratch directory, agent digest |
| `POST /shutdown` | stop |
| `GET /alive` | unauthenticated liveness; carries no nonce, so it can never be read as a measurement |

Every request presents a bearer token derived from the session token and carries a nonce.
Every answer comes back inside an envelope signed with a *different* subkey of the same
token, covering the nonce, the exit status, both streams and the agent's own source digest.
The caller rejects anything that does not verify -- which is what stops a squatter on the
rendezvous host, or an edited copy of this repository, from quietly changing a result.

## Rules this repository must keep

1. **It logs nothing.** Not the request, not the command, not the output. The commands can
   carry bearer credentials and these logs are world-readable.
2. **It uploads no artifacts.** The session's scratch directory can hold private keys.
3. **It contains no literal belonging to the software under test** -- no port, no URL, no
   filename, no product name. Everything specific arrives over `/exec`.

Rule 3 is enforced upstream: this tree is mirrored in the private repository that publishes
it, and a unit test there fails the build if a denylisted token ever appears here.

## Licence

MIT. See `LICENSE`.
