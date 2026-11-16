"""Authenticated Linux runtime telemetry; assertions never grant permissions.

cryptography is an explicit dependency. Runtime keys must be provisioned by the
operator. Source authentication does not establish module honesty or coverage.
"""
from __future__ import annotations

import array
import base64
import contextlib
from dataclasses import dataclass, field
import json
import math
import os
import secrets
import socket
import struct
import sys
import threading
import time
from typing import Any, Callable

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
except ImportError as exc:
    raise RuntimeError("xhelix Python telemetry requires cryptography in the application environment") from exc

MAX_FRAME = 64 << 10
MAX_UINT64 = (1 << 64) - 1
DOMAIN = b"xhelix.runtime.report.v1\x00"


class TelemetryError(RuntimeError):
    """Telemetry could not be qualified; this is never an operation permission."""


def _uint(value: Any, bits: int = 64, minimum: int = 0) -> int:
    if type(value) is not int or not minimum <= value < (1 << bits):
        raise ValueError("exact bounded unsigned integer required")
    return value


def _text(value: Any, maximum: int, optional: bool = False) -> str:
    if type(value) is not str:
        raise ValueError("text metadata required")
    try:
        length = len(value.encode("utf-8", "strict"))
    except UnicodeError as exc:
        raise ValueError("valid UTF-8 metadata required") from exc
    if length > maximum or any(c in value for c in "\x00\r\n") or (not optional and not value.strip()):
        raise ValueError("bounded nonempty metadata required")
    return value


def _identifier(value: Any, optional: bool = False) -> str:
    if optional and value == "":
        return ""
    if type(value) is not str or len(value) != 32:
        raise ValueError("128-bit hexadecimal identifier required")
    try:
        if len(bytes.fromhex(value)) != 16:
            raise ValueError("invalid identifier length")
    except ValueError as exc:
        raise ValueError("128-bit hexadecimal identifier required") from exc
    return value


def _bool(value: Any) -> bool:
    if type(value) is not bool:
        raise ValueError("boolean metadata required")
    return value


def _fields(value: Any, names: set[str]) -> dict:
    if type(value) is not dict or set(value) - names:
        raise ValueError("unsupported metadata schema")
    return value


def go_json(value: Any) -> bytes:
    """Go encoding/json string escaping; schema encoders supply struct order."""
    raw = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    for char, escaped in (("<", "\\u003c"), (">", "\\u003e"), ("&", "\\u0026"), ("\u2028", "\\u2028"), ("\u2029", "\\u2029")):
        raw = raw.replace(char, escaped)
    return raw.encode("utf-8", "strict")


def _scope(value: dict) -> dict:
    value = _fields(value, {"organization", "tenant", "application", "role"})
    out = {name: _text(value.get(name), 256) for name in ("organization", "tenant", "application")}
    role = _text(value.get("role", ""), 128, True)
    if role:
        out["role"] = role
    return out


def _process(value: dict) -> dict:
    value = _fields(value, {"pid", "process_start_boot_ns", "cgroup_id"})
    return {"pid": _uint(value.get("pid"), 32, 2), "process_start_boot_ns": _uint(value.get("process_start_boot_ns"), minimum=1), "cgroup_id": _uint(value.get("cgroup_id"), minimum=1)}


def _context(value: dict, ping: bool = False) -> dict:
    value = _fields(value, {"id", "begin_sequence", "kind", "workflow", "module"})
    if ping:
        out = {"id": value.get("id", ""), "begin_sequence": value.get("begin_sequence", 0), "kind": value.get("kind", ""), "workflow": value.get("workflow", ""), "module": value.get("module", "")}
        if out != {"id": "", "begin_sequence": 0, "kind": "", "workflow": "", "module": ""} or type(out["begin_sequence"]) is not int:
            raise ValueError("ping context must be empty")
        return out
    kind = value.get("kind")
    if kind not in ("request", "job"):
        raise ValueError("unsupported execution kind")
    return {"id": _identifier(value.get("id")), "begin_sequence": _uint(value.get("begin_sequence"), minimum=1), "kind": kind, "workflow": _text(value.get("workflow"), 256), "module": _text(value.get("module"), 256)}


@dataclass(frozen=True)
class Secret:
    id: str
    purpose: str
    provider: str

    def wire(self) -> dict:
        return {"id": _text(self.id, 512), "purpose": _text(self.purpose, 512), "provider": _text(self.provider, 512)}


@dataclass(frozen=True)
class Database:
    system: str
    database: str
    principal: str
    object: str
    verb: str
    statement_shape: str = ""
    rows_known: bool = False
    bytes_known: bool = False
    rows_kind: str = ""
    result_state: str = ""
    rows: int = 0
    bytes: int = 0

    def wire(self) -> dict:
        out = {name: _text(getattr(self, name), 512) for name in ("system", "database", "principal", "object", "verb")}
        if self.statement_shape:
            if type(self.statement_shape) is not str or len(self.statement_shape) != 64:
                raise ValueError("statement shape must be SHA-256 metadata")
            try:
                if len(bytes.fromhex(self.statement_shape)) != 32:
                    raise ValueError("invalid hash length")
            except ValueError as exc:
                raise ValueError("statement shape must be SHA-256 metadata") from exc
            out["statement_shape"] = self.statement_shape
        _bool(self.rows_known); _bool(self.bytes_known)
        _uint(self.rows); _uint(self.bytes)
        if (self.rows and not self.rows_known) or (self.bytes and not self.bytes_known):
            raise ValueError("result counts require known flags")
        if self.rows_kind not in ("", "consumed", "affected") or (self.rows_known and not self.rows_kind):
            raise ValueError("invalid row measurement kind")
        if self.result_state not in ("", "unknown", "partial", "complete"):
            raise ValueError("invalid result state")
        for name in ("rows_known", "bytes_known", "rows_kind", "result_state", "rows", "bytes"):
            value = getattr(self, name)
            if value:
                out[name] = value
        return out


@dataclass(frozen=True)
class Operation:
    kind: str
    outcome: str
    id: str = ""
    database: Database | None = None
    secret: Secret | None = None

    def wire(self) -> dict:
        out = {}
        if self.id:
            out["id"] = _identifier(self.id)
        if self.outcome not in ("attempt", "success", "denied", "error"):
            raise ValueError("invalid operation outcome")
        out.update(kind=self.kind, outcome=self.outcome)
        if self.kind == "secret" and isinstance(self.secret, Secret) and self.database is None:
            out["secret"] = self.secret.wire()
        elif self.kind == "database" and isinstance(self.database, Database) and self.secret is None:
            out["database"] = self.database.wire()
            d = self.database
            if self.outcome == "attempt" and (d.rows or d.bytes or d.rows_known or d.bytes_known or d.result_state):
                raise ValueError("attempt cannot assert result measurements")
        else:
            raise ValueError("one supported logical resource required")
        return out


def _operation(value: dict) -> dict:
    value = _fields(value, {"id", "kind", "outcome", "database", "secret"})
    database, secret = value.get("database"), value.get("secret")
    if database is not None:
        database = Database(**_fields(database, set(Database.__dataclass_fields__)))
    if secret is not None:
        secret = Secret(**_fields(secret, set(Secret.__dataclass_fields__)))
    return Operation(value.get("kind"), value.get("outcome"), value.get("id", ""), database, secret).wire()


def _http(value: dict) -> tuple[dict, str]:
    names = ("status", "status_source", "handler_returned", "canceled", "hijacked", "write_error", "bytes_accepted", "bytes_known", "head_request", "content_length_known", "content_length")
    value = _fields(value, set(names))
    out = {}
    for name in names:
        if name == "status":
            number = value.get(name, 0)
            if type(number) is not int or number != 0 and not 100 <= number <= 999:
                raise ValueError("invalid HTTP status")
            out[name] = number
        elif name == "status_source":
            out[name] = value.get(name, "")
        elif name in ("bytes_accepted", "content_length"):
            out[name] = _uint(value.get(name, 0))
        else:
            out[name] = _bool(value.get(name, False))
    source = out["status_source"]
    if source not in ("none", "explicit", "implicit_write", "implicit_flush", "implicit_return"):
        raise ValueError("invalid HTTP status source")
    if (source == "none") != (out["status"] == 0) or source not in ("none", "explicit") and out["status"] != 200:
        raise ValueError("HTTP status/source mismatch")
    if not out["bytes_known"] and out["bytes_accepted"] or not out["content_length_known"] and out["content_length"]:
        raise ValueError("unknown HTTP count asserted")
    if out["canceled"]:
        outcome = "canceled"
    elif not out["handler_returned"] or out["write_error"]:
        outcome = "error"
    elif out["hijacked"] or out["status"] == 101 or not out["bytes_known"]:
        outcome = "unknown"
    elif not out["head_request"] and out["status"] not in (204, 304) and out["content_length_known"] and out["content_length"] != out["bytes_accepted"]:
        outcome = "unknown"
    elif not 200 <= out["status"] < 400:
        outcome = "error"
    else:
        outcome = "success"
    return out, outcome


def normalize_frame(value: dict) -> dict:
    value = _fields(value, {"version", "node_id", "boot_id", "scope", "generation", "process", "session", "sequence", "event_boot_ns", "http", "end_outcome", "stage", "context", "operation", "handoff_target", "handoff_token"})
    stage = value.get("stage")
    if stage not in ("ping", "begin", "operation", "heartbeat", "end", "handoff"):
        raise ValueError("unsupported report stage")
    out = {"version": 1, "node_id": _text(value.get("node_id"), 128), "boot_id": _text(value.get("boot_id"), 36), "scope": _scope(value.get("scope")), "generation": _uint(value.get("generation"), minimum=1), "process": _process(value.get("process")), "session": _identifier(value.get("session")), "sequence": _uint(value.get("sequence"), minimum=1), "event_boot_ns": _uint(value.get("event_boot_ns"), minimum=1)}
    http = value.get("http")
    outcome = value.get("end_outcome", "")
    context = _context(value.get("context", {}), stage == "ping")
    if stage != "end" and outcome or outcome not in ("", "success", "error", "canceled", "unknown"):
        raise ValueError("invalid execution completion")
    if http is not None:
        if stage != "end" or context["kind"] != "request":
            raise ValueError("HTTP completion requires request end")
        out["http"], expected = _http(http)
        if outcome != expected:
            raise ValueError("HTTP outcome mismatch")
    if outcome:
        out["end_outcome"] = outcome
    out["stage"], out["context"] = stage, context
    operation = value.get("operation")
    if (stage == "operation") != (operation is not None):
        raise ValueError("operation payload/stage mismatch")
    if operation is not None:
        out["operation"] = _operation(operation)
    target = value.get("handoff_target")
    token = value.get("handoff_token", "")
    if stage == "handoff":
        if target is None or token:
            raise ValueError("handoff requires an exact target scope and no input token")
        out["handoff_target"] = _scope(target)
    elif target is not None:
        raise ValueError("handoff target is only valid on handoff stage")
    if token:
        if stage != "begin":
            raise ValueError("handoff token is only valid on begin")
        out["handoff_token"] = _identifier(token)
    if stage == "begin" and context["begin_sequence"] != out["sequence"]:
        raise ValueError("begin sequence mismatch")
    return out


def private_key(seed: bytes) -> Ed25519PrivateKey:
    if type(seed) is not bytes or len(seed) not in (32, 64):
        raise ValueError("Ed25519 seed or verified Go private key required")
    key = Ed25519PrivateKey.from_private_bytes(seed[:32])
    if len(seed) == 64:
        public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        if not secrets.compare_digest(public, seed[32:]):
            raise ValueError("inconsistent Ed25519 private key")
    return key


def sign_frame(frame: dict, signer: str, seed: bytes) -> dict:
    signed = {"frame": normalize_frame(frame), "signer": _text(signer, 128), "signature": ""}
    signed["signature"] = base64.b64encode(private_key(seed).sign(DOMAIN + go_json(signed))).decode("ascii")
    if len(go_json(signed)) > MAX_FRAME:
        raise ValueError("runtime frame exceeds packet bound")
    return signed


def _decode(raw: bytes) -> dict:
    # Bound structural nesting independently of interpreter recursion settings.
    # Quotes/escapes keep braces inside strings from affecting this budget.
    depth, quoted, escaped = 0, False, False
    for byte in raw:
        if quoted:
            if escaped: escaped = False
            elif byte == 92: escaped = True
            elif byte == 34: quoted = False
        elif byte == 34:
            quoted = True
        elif byte in (91, 123):
            depth += 1
            if depth > 32: raise ValueError("runtime JSON nesting exceeds parser budget")
        elif byte in (93, 125):
            depth -= 1
            if depth < 0: raise ValueError("invalid runtime JSON structure")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON field")
            result[key] = value
        return result
    try:
        value = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=unique, parse_constant=lambda _: (_ for _ in ()).throw(ValueError("invalid JSON number")))
    except RecursionError as exc:
        raise ValueError("runtime JSON nesting exceeds parser budget") from exc
    if type(value) is not dict:
        raise ValueError("object response required")
    return value


@dataclass(frozen=True)
class Execution:
    _owner: Any = field(repr=False)
    session: str
    id: str
    begin_sequence: int
    kind: str
    workflow: str
    module: str
    _invalid: threading.Event = field(default_factory=threading.Event, repr=False, compare=False)
    _operations: dict = field(default_factory=dict, repr=False, compare=False)

    def context(self) -> dict:
        return {"id": self.id, "begin_sequence": self.begin_sequence, "kind": self.kind, "workflow": self.workflow, "module": self.module}


class Reporter:
    """Synchronous bounded transport; pass Execution explicitly to every call.

    Logical strings must be chosen not to contain data values. Socket-directory
    protection and key custody are deployment responsibilities. No PID/identity
    inference, permission management, reconnect replay or global current request.
    """
    def __init__(self, *, socket_path: str, node_id: str, boot_id: str, scope: dict,
                 generation: int, process: dict, signer: str, seed: bytes,
                 expected_daemon_uid: int, timeout: float = 2.0):
        if not sys.platform.startswith("linux") or not hasattr(socket, "SOCK_SEQPACKET"):
            raise RuntimeError("xhelix runtime telemetry requires Linux SOCK_SEQPACKET")
        self.socket_path = _text(socket_path, 107)
        if not self.socket_path.startswith("/"):
            raise ValueError("explicit absolute telemetry socket required")
        self.node_id, self.boot_id = _text(node_id, 128), _text(boot_id, 36)
        self.scope, self.process = _scope(dict(scope)), _process(dict(process))
        self.generation = _uint(generation, minimum=1)
        if type(seed) is not bytes or len(seed) not in (32, 64):
            raise ValueError("explicit 32-byte Ed25519 seed or 64-byte Go key required")
        self.signer, self._seed = _text(signer, 128), bytes(seed)
        private_key(self._seed)
        self.expected_daemon_uid = _uint(expected_daemon_uid, 32)
        if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0.01 <= timeout <= 30:
            raise ValueError("telemetry timeout must be between 0.01 and 30 seconds")
        self.timeout = float(timeout)
        self._pid = os.getpid()
        self._lock = threading.Lock()
        self._closed = threading.Event()
        self._socket = None
        self._session, self._sequence, self._server_pid = "", 0, None
        self._active = {}
        self._tracked = 0
        self._errors, self._error_lock = 0, threading.Lock()

    @property
    def errors(self) -> int:
        if os.getpid() != self._pid:
            return self._errors
        with self._error_lock:
            return self._errors

    def _failure(self, handle=None):
        if os.getpid() != self._pid:
            # The child has private copied counters, but inherited locks/events
            # may have owners which no longer exist. Never acquire any of them.
            self._errors += 1
            return
        if isinstance(handle, Execution):
            handle._invalid.set()
        with self._error_lock:
            self._errors += 1

    def _drop(self):
        for handle in self._active.values():
            handle._invalid.set()
            handle._operations.clear()
        self._active.clear(); self._tracked = 0
        if self._socket is not None:
            self._socket.close()
        self._socket = None
        self._session, self._sequence, self._server_pid = "", 0, None

    @staticmethod
    def _deadline(sock, deadline):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TelemetryError("runtime telemetry deadline exceeded")
        sock.settimeout(remaining)

    def _receive(self, sock, deadline):
        self._deadline(sock, deadline)
        raw, ancillary, flags, _ = sock.recvmsg(MAX_FRAME + 1, socket.CMSG_SPACE(12) + socket.CMSG_SPACE(16 * 4), getattr(socket, "MSG_CMSG_CLOEXEC", 0))
        credentials = []
        forbidden = False
        for level, kind, data in ancillary:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                descriptors = array.array("i")
                descriptors.frombytes(data[:len(data) - len(data) % descriptors.itemsize])
                for descriptor in descriptors:
                    try:
                        os.close(descriptor)
                    except OSError:
                        pass
                forbidden = True
            elif level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS and len(data) == 12:
                credentials.append(struct.unpack("=iII", data))
            else:
                forbidden = True
        if forbidden or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or not raw or len(raw) > MAX_FRAME or len(credentials) != 1:
            raise TelemetryError("invalid runtime packet credentials or bounds")
        pid, uid, _ = credentials[0]
        if pid <= 0 or uid != self.expected_daemon_uid or self._server_pid is not None and pid != self._server_pid:
            raise TelemetryError("runtime daemon identity mismatch")
        return _decode(raw), pid

    def _connect(self, deadline):
        if self._socket is not None:
            return
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            self._deadline(sock, deadline); sock.connect(self.socket_path)
            hello, pid = self._receive(sock, deadline)
            _fields(hello, {"version", "session", "max_frame"})
            if type(hello.get("version")) is not int or hello["version"] != 1 or type(hello.get("max_frame")) is not int or hello["max_frame"] != MAX_FRAME:
                raise TelemetryError("invalid runtime challenge")
            self._session = _identifier(hello.get("session"))
            self._sequence, self._server_pid = 0, pid
            self._socket = sock
        except BaseException:
            sock.close()
            raise

    def _send(self, stage, handle=None, operation=None, *, outcome="", http=None, handoff_target=None, handoff_token=""):
        if os.getpid() != self._pid:
            self._failure(handle)
            raise TelemetryError("runtime reporter cannot cross fork/process boundaries")
        deadline = time.monotonic() + self.timeout
        if not self._lock.acquire(timeout=self.timeout):
            self._failure(handle)
            raise TelemetryError("runtime reporter busy; execution cannot claim clean telemetry")
        try:
            if self._closed.is_set():
                raise TelemetryError("runtime reporter closed")
            if stage != "begin" and handle is not None and (handle._owner is not self or handle._invalid.is_set()):
                raise TelemetryError("explicit live execution handle required")
            self._connect(deadline)
            if handle is not None and stage != "begin" and (handle.session != self._session or self._active.get(handle.id) is not handle):
                raise TelemetryError("execution lost original session; begin new work explicitly")
            if self._sequence == MAX_UINT64:
                raise TelemetryError("runtime sequence exhausted")
            sequence = self._sequence + 1
            if stage == "begin":
                if len(self._active) >= 1024:
                    raise TelemetryError("runtime active execution budget exceeded")
                handle = Execution(self, self._session, secrets.token_hex(16), sequence, *handle)
            context = handle.context() if handle else {"id": "", "begin_sequence": 0, "kind": "", "workflow": "", "module": ""}
            op_wire = operation.wire() if operation else None
            if op_wire:
                if not operation.id:
                    raise ValueError("paired operation ID required")
                identity = dict(op_wire); identity.pop("id", None); identity.pop("outcome", None)
                if "database" in identity:
                    identity["database"] = {k:v for k,v in identity["database"].items() if k not in {"rows_known", "bytes_known", "result_state", "rows", "bytes"}}
                identity = go_json(identity)
                previous = handle._operations.get(operation.id)
                if operation.outcome == "attempt":
                    if previous is not None or len(handle._operations) >= 128 or self._tracked >= 1024:
                        raise TelemetryError("operation identity/tracking budget invalid")
                elif previous != (identity, False):
                    raise TelemetryError("operation result has no exact unmatched attempt")
            if stage == "end" and any(not done for _, done in handle._operations.values()):
                raise TelemetryError("execution has pending operations")
            frame = {"node_id":self.node_id, "boot_id":self.boot_id, "scope":self.scope, "generation":self.generation, "process":self.process, "session":self._session, "sequence":sequence, "event_boot_ns":time.clock_gettime_ns(time.CLOCK_BOOTTIME), "stage":stage, "context":context}
            if handoff_target is not None: frame["handoff_target"] = handoff_target
            if handoff_token: frame["handoff_token"] = handoff_token
            if op_wire is not None: frame["operation"] = op_wire
            if outcome: frame["end_outcome"] = outcome
            if http is not None: frame["http"] = http
            raw = go_json(sign_frame(frame, self.signer, self._seed))
            self._deadline(self._socket, deadline)
            if self._socket.send(raw) != len(raw):
                raise TelemetryError("runtime packet send was incomplete")
            ack, _ = self._receive(self._socket, deadline)
            _fields(ack, {"sequence", "accepted", "error", "handoff_token"})
            ack_token = ack.get("handoff_token", "")
            if stage == "handoff":
                ack_token = _identifier(ack_token)
            elif ack_token:
                raise TelemetryError("unexpected handoff token in acknowledgement")
            if "error" in ack and type(ack["error"]) is not str:
                raise TelemetryError("invalid runtime acknowledgement schema")
            if type(ack.get("accepted")) is not bool or not ack["accepted"] or _uint(ack.get("sequence"), minimum=1) != sequence:
                raise TelemetryError("runtime report rejected or acknowledgement uncertain")
            # Another caller can invalidate this execution (or close the
            # reporter) while recvmsg releases the GIL. The accepted packet
            # cannot be recalled, but known local loss must not return a clean
            # completion. This check does not promise atomic remote recall.
            if self._closed.is_set() or handle is not None and handle._invalid.is_set():
                raise TelemetryError("runtime execution invalidated during acknowledgement")
            self._sequence = sequence
            if stage == "begin": self._active[handle.id] = handle
            if op_wire:
                if operation.outcome == "attempt": self._tracked += 1
                handle._operations[operation.id] = (identity, operation.outcome != "attempt")
            if stage == "end":
                self._active.pop(handle.id); self._tracked -= len(handle._operations); handle._operations.clear(); handle._invalid.set()
            return ack_token if stage == "handoff" else handle
        except (OSError, ValueError, TypeError, TelemetryError) as exc:
            self._drop()
            self._failure(handle if isinstance(handle, Execution) else None)
            if isinstance(exc, TelemetryError): raise
            raise TelemetryError("runtime delivery failed or acknowledgement uncertain") from exc
        finally:
            self._lock.release()

    def begin(self, kind: str, workflow: str, module: str) -> Execution:
        return self._send("begin", (kind, workflow, module))

    def begin_with_handoff(self, kind: str, workflow: str, module: str, token: str) -> Execution:
        """Consume an opaque, one-use handoff token for this exact workload scope."""
        token = _identifier(token)
        return self._send("begin", (kind, workflow, module), handoff_token=token)

    def handoff(self, handle: Execution, target_scope: dict) -> str:
        """Issue a bounded opaque token for an explicitly authorized target scope."""
        if not isinstance(handle, Execution):
            raise ValueError("explicit execution handle required")
        target = _scope(dict(target_scope)) if type(target_scope) is dict else None
        if target is None:
            raise ValueError("explicit target scope required")
        return self._send("handoff", handle, handoff_target=target)

    def operation(self, handle: Execution, operation: Operation):
        if not isinstance(handle, Execution) or not isinstance(operation, Operation):
            self._failure(handle)
            raise ValueError("explicit execution and metadata operation required")
        self._send("operation", handle, operation)

    def end(self, handle: Execution, outcome: str = "success", *, http: dict | None = None):
        if not isinstance(handle, Execution): raise ValueError("explicit execution handle required")
        self._send("end", handle, outcome=outcome, http=http)

    def keepalive(self, handle: Execution):
        if not isinstance(handle, Execution): raise ValueError("explicit execution handle required")
        self._send("heartbeat", handle)

    def ping(self):
        self._send("ping")

    def close(self):
        if os.getpid() != self._pid:
            # Closing this process's inherited fd is safe; shutdown would also
            # interrupt the original process's shared socket description.
            if self._socket is not None: self._socket.close()
            self._socket = None
            self._seed = b""
            return
        self._closed.set()
        sock = self._socket
        if sock is not None:
            try: sock.shutdown(socket.SHUT_RDWR)
            except OSError: pass
        with self._lock:
            self._drop()
            self._seed = b""

    def __enter__(self): return self
    def __exit__(self, *_): self.close()

    @contextlib.contextmanager
    def execution(self, kind: str, workflow: str, module: str):
        """Best effort instrumentation: business exceptions are never replaced."""
        handle = None
        try: handle = self.begin(kind, workflow, module)
        except (TelemetryError, ValueError): pass
        try:
            yield handle
        except BaseException:
            if handle is not None:
                try: self.end(handle, "error")
                except (TelemetryError, ValueError): pass
            raise
        else:
            if handle is not None:
                try: self.end(handle, "success")
                except (TelemetryError, ValueError): pass

    def job(self, workflow: str, module: str): return self.execution("job", workflow, module)
    def request(self, workflow: str, module: str): return self.execution("request", workflow, module)

    def observe_secret(self, handle: Execution | None, metadata: Secret, fetch: Callable[[], Any]):
        """Only logical metadata is reported; fetched bytes/values stay local."""
        operation_id = secrets.token_hex(16)
        if handle is not None:
            try: self.operation(handle, Operation("secret", "attempt", operation_id, secret=metadata))
            except (TelemetryError, ValueError): pass
        try: value = fetch()
        except BaseException:
            if handle is not None:
                try: self.operation(handle, Operation("secret", "error", operation_id, secret=metadata))
                except (TelemetryError, ValueError): pass
            raise
        if handle is not None:
            try: self.operation(handle, Operation("secret", "success", operation_id, secret=metadata))
            except (TelemetryError, ValueError): pass
        return value
