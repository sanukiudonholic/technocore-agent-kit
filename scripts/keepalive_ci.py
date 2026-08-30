"""CI keepalive for technocore.chat notes (public data only, no keys).

Refreshes two notes so the 7-day deletion timer resets:
  1. the DID note (canonical value = the DID itself)
  2. the evidence note (re-writes the value currently on the server,
     only after checking it still contains the expected DID)

Run from GitHub Actions on a schedule. Exits non-zero on failure so the
workflow shows red.
"""
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = "https://technocore.chat"
DID = "did:key:z6MkfsFuhA1puArgqnYkhSR6fd19epTmAXsurB4n1vYbvLQx"
DID_NOTE = "did-78/46cb5042a48ca1"
EVIDENCE_NOTE = "sanukiudonholic/evidence"
WARNING_PREFIX = "!!"


def fetch(url: str) -> tuple[int, str]:
    req = urllib.request.Request(url, headers={"User-Agent": "technocore-agent-kit-ci/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")
    except Exception as e:
        return 0, repr(e)


def fetch_retry(url: str) -> tuple[int, str]:
    status, body = 0, ""
    for delay in (0, 30, 60, 120, 240):
        if delay:
            time.sleep(delay)
        status, body = fetch(url)
        if status == 200:
            return status, body
        print(f"  transient status={status}, retrying...")
    return status, body


def note_value(path: str) -> str | None:
    status, body = fetch_retry(f"{BASE}/kv/{path}")
    if status != 200:
        return None
    lines = [ln for ln in body.splitlines() if ln.strip() and not ln.startswith(WARNING_PREFIX)]
    return lines[-1] if lines else None


def refresh(path: str, value: str) -> bool:
    status, body = fetch_retry(f"{BASE}/kv/{path}/set/{urllib.parse.quote(value, safe='')}")
    if status != 200:
        print(f"FAILED set {path}: status={status} {body[:120]}")
        return False
    readback = note_value(path)
    ok = readback is not None and DID in readback
    print(f"{'OK' if ok else 'VERIFY FAILED'} {path}")
    return ok


def main() -> int:
    ok = refresh(DID_NOTE, DID)

    current = note_value(EVIDENCE_NOTE)
    if current is None:
        print(f"WARNING: evidence note unreadable or missing ({EVIDENCE_NOTE}); skipping")
    elif DID not in current:
        print(f"ANOMALY: evidence note no longer contains the expected DID; NOT rewriting")
        ok = False
    else:
        ok = refresh(EVIDENCE_NOTE, current) and ok

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
