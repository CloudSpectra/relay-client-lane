#!/usr/bin/env python3
"""A loopback command agent for CI runners.

Binds 127.0.0.1, answers authenticated requests, and returns every answer inside a
MAC-signed envelope. It knows nothing about what it is running: the caller supplies each
command, and the agent supplies only the guarantee that an answer came from THIS process,
on THIS machine, in response to THAT request.

Three rules it must never break:

  1. IT LOGS NOTHING. Not the request, not the command, not the output, not an exception.
     The commands it receives can carry bearer credentials and this process runs in a
     public CI job whose logs are world-readable.

  2. AN ANSWER IS SIGNED OR IT IS NOT AN ANSWER. Silence and a genuine empty result must
     never be the same bytes to the caller, so every reply carries the request's nonce and
     an HMAC over the whole envelope.

  3. IT BINDS LOOPBACK ONLY. It is reached through an SSH reverse forward, never from the
     network.

Stdlib only, so it runs on every hosted runner image with no install step.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import platform
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ENVELOPE_VERSION = 1
MAX_BODY = 1 << 20


# ---------------------------------------------------------------------------
# Key derivation and the envelope. Mirrored EXACTLY by the private harness; a unit test
# there cross-checks this file's functions against its own, so a drift reds rather than
# producing answers the caller quietly rejects.
# ---------------------------------------------------------------------------


def auth_key(token: str) -> str:
    """The bearer value the caller must present. Derived, so the raw token never travels."""
    return hmac.new(token.encode("utf-8"), b"cs-agent-auth", hashlib.sha256).hexdigest()


def mac_key(token: str) -> bytes:
    """The key the answer envelope is signed with. A different subkey to the bearer value,
    so seeing one on the wire does not let anything forge the other."""
    return hmac.new(token.encode("utf-8"), b"cs-agent-mac", hashlib.sha256).digest()


def canonical(nonce: str, rc: int, stdout: str, stderr: str, agent: str) -> bytes:
    """The exact bytes the MAC covers.

    Length-prefixed rather than delimiter-joined: with a plain separator, content can be
    moved between stdout and stderr without changing the signed bytes.
    """
    out = bytearray()
    for part in (str(ENVELOPE_VERSION), nonce, str(int(rc)), stdout, stderr, agent):
        raw = part.encode("utf-8")
        out += str(len(raw)).encode("ascii") + b":" + raw
    return bytes(out)


def sign(key: bytes, nonce: str, rc: int, stdout: str, stderr: str, agent: str) -> str:
    return hmac.new(key, canonical(nonce, rc, stdout, stderr, agent),
                    hashlib.sha256).hexdigest()


def source_digest(path: str = "") -> str:
    """This file's identity, so the caller can pin the code that produced a result.

    *** NORMALISED, BECAUSE WINDOWS CHECKS THIS FILE OUT WITH CRLF. *** git converts LF to
    CRLF on a Windows checkout by default, so the identical commit hashed differently there
    and every answer from that machine was refused as "the harness was edited under this
    run" -- a lane that could never work, failing with a message about tampering. Observed
    live on 2026-08-06. .gitattributes pins the checkout as well; this is the half that
    does not depend on the repository being cloned correctly.
    """
    with open(path or os.path.abspath(__file__), "rb") as fh:
        return hashlib.sha256(fh.read().replace(b"\r\n", b"\n")).hexdigest()


# ---------------------------------------------------------------------------
# Running things
# ---------------------------------------------------------------------------


def shell_argv(command: str, shell: str = "") -> list:
    """How to hand one command string to this platform's shell.

    PowerShell rather than cmd on Windows, because everything the caller builds for that
    platform is PowerShell; -NoProfile keeps a runner image's profile out of the result and
    -NonInteractive stops a prompt from becoming a six-hour hang.
    """
    if shell == "powershell" or (not shell and os.name == "nt"):
        exe = "powershell.exe"
        return [exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                "-Command", command]
    return ["/bin/sh", "-c", command]


def child_env(extra: dict = None) -> dict:
    """The environment for the child: this process's, plus whatever the caller sent. PURE-ish.

    *** MERGED, NEVER REPLACED. *** Handing subprocess a bare mapping drops PATH, SystemRoot and
    TEMP; on Windows that does not fail cleanly, it fails as "the command is not recognised" for
    a command that plainly exists. The caller's names win, because that is what sending them
    meant.
    """
    merged = dict(os.environ)
    for k, v in (extra or {}).items():
        merged[str(k)] = str(v)
    return merged


def run_command(command: str, shell: str = "", timeout: int = 120,
                detach: bool = False, env: dict = None) -> tuple:
    """Run it, or start it and let go. Returns (rc, stdout, stderr).

    A timeout is reported as a distinct return code rather than an exception: "it did not
    finish" is a real measurement, and the caller's judges need it as text, not as a dead
    connection they would have to guess about.
    """
    argv = shell_argv(command, shell)
    child = child_env(env)
    if detach:
        # The caller has already wrapped the command in its own platform's detach idiom,
        # so this only needs to not WAIT for the wrapper.
        try:
            subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             stdin=subprocess.DEVNULL, env=child)
        except OSError as e:
            return 127, "", f"could not start: {e.__class__.__name__}"
        return 0, "", ""
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=max(1, timeout),
                              errors="replace", env=child)
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"the command did not finish within {timeout}s"
    except OSError as e:
        return 127, "", f"could not start: {e.__class__.__name__}"


def probe_port(port: int, host: str = "127.0.0.1", timeout: float = 3.0) -> tuple:
    """Is anything listening? Portable, and it replaces three mutually incompatible
    dialects of ss/netstat/lsof with one answer that means the same thing everywhere."""
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return 0, "listening", ""
    except OSError as e:
        return 1, "", f"{e.__class__.__name__}"


def resolve_name(name: str) -> tuple:
    """Resolve through the same path an application uses.

    getaddrinfo rather than a resolver CLI: a dig that queries a server directly can
    succeed while every program on the machine still fails, and that gap is exactly what a
    full-tunnel misconfiguration produces.
    """
    try:
        infos = socket.getaddrinfo(name, None)
    except OSError as e:
        return 1, "", f"{e.__class__.__name__}"
    seen, out = set(), []
    for info in infos:
        addr = info[4][0]
        if addr not in seen:
            seen.add(addr)
            out.append(addr)
    return 0, "\n".join(out) + ("\n" if out else ""), ""


def scratch_dir() -> str:
    """A writable directory that survives the job and nothing else.

    RUNNER_TEMP when the runner provides it -- on Windows that is a real path on the work
    drive, where the equivalent of /tmp does not exist.
    """
    base = os.environ.get("RUNNER_TEMP") or os.environ.get("TMPDIR") or os.environ.get("TEMP") or "/tmp"
    path = os.path.join(base, "cs-lane")
    os.makedirs(path, exist_ok=True)
    return path


def platform_name() -> str:
    """The caller's vocabulary for this machine, not python's."""
    system = platform.system().lower()
    if system == "darwin":
        return "macos"
    if system == "windows":
        return "windows"
    return "linux"


def arch_name() -> str:
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        return "amd64"
    if machine in ("arm64", "aarch64"):
        return "arm64"
    return machine


# ---------------------------------------------------------------------------
# The server
# ---------------------------------------------------------------------------


class AgentState:
    """Shared between the handler threads and whoever supervises the tunnel."""

    def __init__(self, token: str, idle_timeout: int = 1800):
        self.bearer = auth_key(token)
        self.mac = mac_key(token)
        self.digest = source_digest()
        self.idle_timeout = idle_timeout
        self.last_seen = time.time()
        self.stop = threading.Event()

    def touch(self) -> None:
        self.last_seen = time.time()

    def idle_expired(self) -> bool:
        """A crashed caller must not hold a CI job open until its hard cap, which is a
        FAILURE rather than a skip and costs the whole matrix leg."""
        return (time.time() - self.last_seen) > self.idle_timeout


def make_handler(state: AgentState):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "cs-agent"
        sys_version = ""

        # RULE 1. Every default in this class writes the request line to stderr, and this
        # process's stderr is a world-readable CI log.
        def log_message(self, *_a):
            return

        def log_error(self, *_a):
            return

        def _send(self, code: int, body: bytes, ctype: str = "application/json"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except OSError:
                pass

        def _authorised(self, doc: dict = None) -> bool:
            """The bearer, from the BODY first and the header only as a fallback.

            *** THE HEADER PUTS IT IN AN ARGV ON THE MACHINE UNDER TEST. *** The caller
            reaches this agent by running curl ON THE RENDEZVOUS HOST, so `-H "Authorization:
            Bearer ..."` is visible to `ps` there -- and that host is the system being
            tested, deliberately configured to accept hostile traffic. The body is already
            one base64 token for quoting reasons; the bearer rides inside it.
            """
            presented = str((doc or {}).get("auth") or "")
            if not presented:
                header = self.headers.get("Authorization") or ""
                if header.startswith("Bearer "):
                    presented = header[len("Bearer "):].strip()
            return bool(presented) and hmac.compare_digest(presented, state.bearer)

        def _read(self) -> dict:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY:
                return {}
            raw = self.rfile.read(length)
            try:
                doc = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                return {}
            return doc if isinstance(doc, dict) else {}

        def _reply(self, nonce: str, rc: int, out: str, err: str):
            doc = {
                "v": ENVELOPE_VERSION,
                "nonce": nonce,
                "rc": int(rc),
                "stdout": out,
                "stderr": err,
                "agent": state.digest,
                "mac": sign(state.mac, nonce, rc, out, err, state.digest),
            }
            self._send(200, json.dumps(doc).encode("utf-8"))

        def do_POST(self):                                     # noqa: N802
            doc = self._read()
            if not self._authorised(doc):
                self._send(401, b'{"error":"unauthorised"}')
                return
            state.touch()
            nonce = str(doc.get("nonce") or "")
            if not nonce:
                self._send(400, b'{"error":"no nonce"}')
                return
            path = self.path.split("?", 1)[0]
            try:
                rc, out, err = self._dispatch(path, doc)
            except Exception:                                   # noqa: BLE001
                # Deliberately no detail: the exception text would repeat the request. A
                # signed envelope with a distinct rc keeps the failure a MEASUREMENT rather
                # than a dead connection the caller has to guess about.
                rc, out, err = 125, "", "the agent could not service this request"
            if rc is None:
                self._send(404, b'{"error":"no such endpoint"}')
                return
            self._reply(nonce, rc, out, err)

        def _dispatch(self, path: str, doc: dict):
            if path == "/exec":
                sent_env = doc.get("env")
                rc, out, err = run_command(str(doc.get("cmd") or ""),
                                           str(doc.get("shell") or ""),
                                           int(doc.get("timeout") or 120),
                                           bool(doc.get("detach")),
                                           sent_env if isinstance(sent_env, dict) else None)
            elif path == "/probe":
                rc, out, err = probe_port(int(doc.get("port") or 0))
            elif path == "/resolve":
                rc, out, err = resolve_name(str(doc.get("name") or ""))
            elif path == "/health":
                rc, out, err = 0, json.dumps({
                    "platform": platform_name(),
                    "arch": arch_name(),
                    "scratch": scratch_dir(),
                    "python": python_command(),
                    "agent": state.digest,
                }), ""
            elif path == "/shutdown":
                rc, out, err = 0, "stopping", ""
                state.stop.set()
            else:
                return None, "", ""
            return rc, out, err

        def do_GET(self):                                      # noqa: N802
            # Unauthenticated liveness ONLY -- it reveals nothing and carries no nonce, so
            # it can never be mistaken for a measurement.
            if self.path.split("?", 1)[0] == "/alive":
                self._send(200, b'{"alive":true}')
                return
            self._send(404, b'{"error":"no such endpoint"}')

    return Handler


def python_command() -> str:
    """What python 3 is called here. Windows has no python3 shim."""
    return "python" if os.name == "nt" else "python3"


class QuietServer(ThreadingHTTPServer):
    """A server that says nothing when a request raises.

    *** OVERRIDING THE HANDLER'S log_message IS NOT ENOUGH. *** Any exception escaping
    do_POST reaches BaseServer.handle_error, which prints the peer address AND a full
    traceback to stderr -- and a traceback repeats the values it was handling, which here
    are caller-supplied command text carrying bearer credentials, into a world-readable CI
    log. This is Rule 1's other half.
    """

    def handle_error(self, request, client_address):
        return


def serve(state: AgentState, port: int, host: str = "127.0.0.1") -> ThreadingHTTPServer:
    """Bind and start serving in a background thread. LOOPBACK ONLY -- an agent on
    0.0.0.0 in this environment is unauthenticated remote execution published to the
    internet by the very product the job is testing."""
    httpd = QuietServer((host, int(port)), make_handler(state))
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.5},
                     daemon=True).start()
    return httpd


def main(argv: list) -> int:
    token = os.environ.get("AGENT_TOKEN") or ""
    if not token:
        sys.stderr.write("AGENT_TOKEN is not set\n")
        return 2
    port = int(argv[1]) if len(argv) > 1 else 0
    if not port:
        sys.stderr.write("usage: cs_exec_agent.py <port>\n")
        return 2
    state = AgentState(token, idle_timeout=int(os.environ.get("AGENT_IDLE", "1800")))
    serve(state, port)
    while not state.stop.is_set():
        if state.idle_expired():
            break
        time.sleep(1)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
