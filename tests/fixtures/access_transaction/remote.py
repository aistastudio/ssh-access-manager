"""Fixed SSH endpoint for the offline acceptance fixture only."""
import hashlib
import json
import os
from pathlib import Path
import re
import sys

LAB = Path("/opt/access-lab")


def main():
    if (Path(__file__).parent != LAB or not Path("/.dockerenv").is_file()
            or Path("/fixture-data/stage31b").read_bytes() != b"ST-3.1b\n"
            or os.getuid() == 0 or os.environ.get("USER") != "tester"
            or os.environ.get("SSH_CONNECTION", "").split()[::2] != ["127.0.0.1"] * 2
            or len(sys.argv) != 2 or not re.fullmatch("[0-9a-f]{32}", sys.argv[1])):
        raise SystemExit(1)
    sys.path.insert(0, str(LAB))
    import access_preview
    import transaction

    nonce = sys.argv[1]
    print("READY " + nonce, flush=True)
    raw = sys.stdin.buffer.read(16385)
    if len(raw) > 16384:
        raise SystemExit(1)
    message = json.loads(raw, object_pairs_hook=access_preview.unique_fields)
    if not isinstance(message, dict) or set(message) != {"nonce", "request"} or message["nonce"] != nonce:
        raise SystemExit(1)
    request = message["request"]
    if not isinstance(request, dict):
        raise SystemExit(1)
    if request in ({"action": "prove"}, {"action": "prove", "fault": "disconnect"}):
        result = "verified"
    elif set(request) == {"action", "line"} and request["action"] == "preview":
        data = json.dumps(dict(account="tester", nonce=nonce, line=request["line"])).encode()
        try:
            result = access_preview.run(data, nonce)
            del result["request_hash"]
        except (ValueError, OSError):
            result = "rejected"
    elif request.get("action") == "receipt_status":
        result = transaction.receipt_status(request)
        if "id" in result:
            result["session"] = nonce
    else:
        disconnect = request.get("action") == "apply" and request.get("fault") == "disconnect"
        result = transaction.execute({**request, "fault": ""} if disconnect else request)
    if request.get("fault") == "disconnect" and result in ("pending", "verified"):
        # Signal a deterministic test barrier before delivering a response.
        import time
        print("DISCONNECT", flush=True)
        time.sleep(2)
    print(json.dumps(dict(request_hash=hashlib.sha256(raw).hexdigest(), result=result)))


if __name__ == "__main__":
    main()
