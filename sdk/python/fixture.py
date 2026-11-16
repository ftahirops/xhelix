#!/usr/bin/env python3
"""Bounded stdin-only interoperability fixture; never supply production keys."""
import base64
import sys
from xhelix_runtime import MAX_FRAME, Reporter, Secret, Operation, _decode, go_json, sign_frame

def main():
    raw = sys.stdin.buffer.readline(128 << 10)
    if not raw.endswith(b"\n") or len(raw) >= 128 << 10:
        raise ValueError("one bounded JSON line required")
    value = _decode(raw)
    mode = value.get("mode")
    if mode == "sign":
        seed = base64.b64decode(value["seed"], validate=True)
        result = sign_frame(value["frame"], value["signer"], seed)
    elif mode == "session":
        config = dict(value["config"])
        config["seed"] = base64.b64decode(config["seed"], validate=True)
        config["socket_path"] = config.pop("socket")
        with Reporter(**config) as reporter:
            handle = reporter.begin("job", value["workflow"], value["module"])
            violation = value.get("violation", False)
            if type(violation) is not bool:
                raise ValueError("fixture violation must be boolean")
            metadata = Secret("db/admin", "dump", "broker") if violation else Secret("db/reader", "query", "broker")
            operation_id = "01" * 16
            reporter.operation(handle, Operation("secret", "attempt", operation_id, secret=metadata))
            reporter.operation(handle, Operation("secret", "success", operation_id, secret=metadata))
            reporter.end(handle)
            result = {"ok": True, "errors": reporter.errors, "reports": 4}
    else:
        raise ValueError("unsupported fixture mode")
    sys.stdout.buffer.write(go_json(result) + b"\n")

if __name__ == "__main__":
    try: main()
    except Exception:
        sys.stderr.write("xhelix Python fixture failed\n")
        raise SystemExit(1)
