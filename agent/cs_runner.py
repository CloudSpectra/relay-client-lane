#!/usr/bin/env python3
"""Bring one CI runner online as a remotely drivable machine, then hold it there.

Reads a single base64 rendezvous blob from the environment (delivered as a repository
secret, so it is masked and never appears in a public log), starts the loopback exec agent,
and keeps an SSH reverse forward open to the rendezvous host for as long as the caller
needs it.

The forward is SUPERVISED, not fired once. `ssh -N -R` is a single TCP connection with no
keepalive by default: behind the runner's NAT an idle period silently drops it, and the
caller then reads silence where it expects measurements. This process reconnects until it
is told to stop, until its deadline, or until the agent has heard nothing for long enough
to conclude the caller is gone.

Stdlib only. Logs the fact of a reconnect and NOTHING ELSE -- no host, no port, no key, no
command, because this output is world-readable.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import time

import cs_exec_agent as agent

RECONNECT_BACKOFF_S = (2, 5, 10, 20, 30)

# *** WHY THE FORWARD FAILED, WITHOUT SAYING WHERE. ***
# This job's log is PUBLIC. ssh's own stderr names the rendezvous host, its port and the account,
# so it cannot be printed -- which is why it was discarded outright. The cost of that showed up on
# ct-11-7: twenty identical "reverse forward not established" lines across seventeen minutes, and
# no way to tell "I could not reach the host" from "the host refused my key" from "the host
# refused the forward". Three completely different faults, one indistinguishable symptom, and the
# next step was guesswork.
#
# A CATEGORY is safe: it names the failure mode and nothing about the target. Ordered most
# specific first, because ssh often prints several lines and the last word should go to the most
# precise match.
SSH_FAILURE_PATTERNS = (
    ("remote port forwarding failed", "the rendezvous refused the reverse forward "
                                      "(its key options or AllowTcpForwarding)"),
    ("permission denied", "the rendezvous refused our key"),
    ("publickey", "the rendezvous refused our key"),
    ("connection refused", "nothing is listening on the rendezvous"),
    ("connection timed out", "the rendezvous is unreachable (filtered or down)"),
    ("timed out", "the rendezvous is unreachable (filtered or down)"),
    ("no route to host", "the rendezvous is unreachable (no route)"),
    ("name or service not known", "the rendezvous address does not resolve"),
    ("could not resolve hostname", "the rendezvous address does not resolve"),
    ("host key verification failed", "the rendezvous host key changed"),
)


def ssh_failure_reason(stderr: str) -> str:
    """Classify ssh's stderr into a phrase safe for a PUBLIC log. PURE.

    Returns "" when nothing matches, so the caller says only what it already said rather than
    inventing a cause -- and never echoes the text, which carries the host and port.
    """
    low = (stderr or "").lower()
    for needle, reason in SSH_FAILURE_PATTERNS:
        if needle in low:
            return reason
    return ""


RENDEZVOUS_VERSION = 1
REQUIRED = ("host", "ssh_port", "remote_port", "local_port",
            "agent_token", "forward_key")


def parse_blob(blob: str, platform_name: str) -> dict:
    """Read THIS machine's leg out of the rendezvous bundle, or raise with what is missing.

    One secret carries the whole matrix, because a repository secret is a single string.
    Selecting by the platform the job was told it is -- rather than by what the machine
    reports -- keeps the caller's port assignment authoritative: two legs that both decided
    they were "linux" would request the same reverse-forward port, and the second would be
    refused while the caller drove the first and labelled it twice.
    """
    doc = json.loads(base64.b64decode((blob or "").strip()).decode("utf-8"))
    if not isinstance(doc, dict) or doc.get("v") != RENDEZVOUS_VERSION:
        raise ValueError(f"rendezvous bundle version {doc.get('v') if isinstance(doc, dict) else '?'}"
                         f", expected {RENDEZVOUS_VERSION}")
    leg = (doc.get("legs") or {}).get(platform_name)
    if not leg:
        raise ValueError(f"the bundle carries no leg for {platform_name!r}")
    missing = [k for k in REQUIRED if not leg.get(k)]
    if missing:
        raise ValueError("the rendezvous leg is missing: " + ", ".join(missing))
    return leg


def write_key(material: str, path: str) -> str:
    """Put the forward's private key on disk with permissions ssh will accept.

    OpenSSH refuses a key whose file is group- or world-readable, and on Windows it refuses
    one whose ACL grants anybody but the owner -- a mode bit is not enough there, so the
    ACL is reset explicitly. Getting this wrong presents as an authentication failure,
    which reads like a wrong key rather than a wrong file mode.
    """
    raw = base64.b64decode(material.encode("utf-8")).decode("utf-8")
    if not raw.endswith("\n"):
        raw += "\n"
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(raw)
    if os.name == "nt":
        user = os.environ.get("USERNAME") or "%USERNAME%"
        subprocess.run(["icacls", path, "/inheritance:r"], capture_output=True, check=False)
        subprocess.run(["icacls", path, "/grant:r", f"{user}:R"],
                       capture_output=True, check=False)
    else:
        os.chmod(path, 0o600)
    return path


def tunnel_argv(doc: dict, key_path: str, user: str) -> list:
    """The reverse-forward command line.

    ExitOnForwardFailure is what turns a refused bind into an exit instead of a connection
    that stays up forwarding nothing -- in which case the caller talks to whatever squatted
    the port first. ServerAlive* is why an idle period does not silently end the run.
    """
    return [
        "ssh", "-N",
        "-p", str(int(doc["ssh_port"])),
        "-i", key_path,
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=" + os.devnull,
        "-o", "LogLevel=ERROR",
        "-o", "ExitOnForwardFailure=yes",
        "-o", "ServerAliveInterval=15",
        "-o", "ServerAliveCountMax=3",
        "-o", "ConnectTimeout=20",
        "-R", f"127.0.0.1:{int(doc['remote_port'])}:127.0.0.1:{int(doc['local_port'])}",
        f"{user}@{doc['host']}",
    ]


def supervise(argv: list, state, deadline: float) -> int:
    """Keep the forward up until the agent is told to stop, or the deadline passes.

    The reconnect loop matters more than it looks: the key is installed on the far side
    only after this job has started, so the FIRST attempts are expected to be refused. A
    one-shot connect would make that race fatal.
    """
    attempt = 0
    while not state.stop.is_set() and time.time() < deadline:
        if state.idle_expired():
            sys.stdout.write("agent idle; the caller is gone -- stopping\n")
            sys.stdout.flush()
            return 0
        # stderr is CAPTURED rather than discarded, and never echoed: it is classified into a
        # safe category below. See SSH_FAILURE_PATTERNS.
        proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                stdin=subprocess.DEVNULL)
        while proc.poll() is None:
            if state.stop.is_set() or time.time() >= deadline or state.idle_expired():
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                break
            time.sleep(1)
        if state.stop.is_set():
            break
        attempt += 1
        pause = RECONNECT_BACKOFF_S[min(attempt - 1, len(RECONNECT_BACKOFF_S) - 1)]
        # The FACT of a reconnect is safe to say and useful to whoever reads the job
        # afterwards. The host, the port and the reason are not.
        reason = ""
        try:
            if proc.stderr is not None:
                reason = ssh_failure_reason(proc.stderr.read().decode("utf-8", "replace"))
        except Exception:  # noqa: BLE001 -- diagnosing a failure must never cause one
            reason = ""
        if reason:
            sys.stdout.write(f"  reason: {reason}\n")
        sys.stdout.write(f"reverse forward not established (attempt {attempt}); "
                         f"retrying in {pause}s\n")
        sys.stdout.flush()
        for _ in range(pause):
            if state.stop.is_set() or state.idle_expired():
                break
            time.sleep(1)
    return 0


def main(argv: list) -> int:
    blob = os.environ.get("LANE_RENDEZVOUS") or ""
    if not blob:
        sys.stderr.write(
            "LANE_RENDEZVOUS is empty. On a fork pull request the repository secret is "
            "deliberately withheld, and this job cannot run there.\n")
        return 2
    told = (os.environ.get("LANE_PLATFORM") or "").strip().lower()
    if not told:
        sys.stderr.write("LANE_PLATFORM is empty; the job must say which leg it is.\n")
        return 2
    try:
        doc = parse_blob(blob, told)
    except (ValueError, json.JSONDecodeError) as e:
        sys.stderr.write(f"the rendezvous blob could not be read: {e}\n")
        return 2

    minutes = int(os.environ.get("LANE_TIMEOUT_MINUTES", "60"))
    deadline = time.time() + minutes * 60

    scratch = agent.scratch_dir()
    key_path = write_key(doc["forward_key"], os.path.join(scratch, "cs_forward_key"))

    state = agent.AgentState(doc["agent_token"],
                             idle_timeout=int(os.environ.get("AGENT_IDLE", "1800")))
    agent.serve(state, int(doc["local_port"]))
    sys.stdout.write(f"agent listening on loopback; platform={agent.platform_name()} "
                     f"arch={agent.arch_name()} agent={state.digest[:12]}\n")
    sys.stdout.flush()

    user = doc.get("forward_user") or "cstunnel"
    rc = supervise(tunnel_argv(doc, key_path, user), state, deadline)

    try:
        os.remove(key_path)
    except OSError:
        pass
    sys.stdout.write("done\n")
    return rc


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
