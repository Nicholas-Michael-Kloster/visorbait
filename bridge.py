"""
visorbait Python bridge - call the Go binary from a Python scanner.

Usage:
    from bridge import is_honeypot
    m = is_honeypot(response_body, ip=host_ip, asn=host_asn)
    if m:
        print(f"skip: honeypot {m['fleet']} confidence={m['confidence']}")
        continue
"""
import json
import shutil
import subprocess
from typing import Optional


def is_honeypot(body: str, ip: str = "", asn: str = "",
                binary: str = "visorbait", timeout: int = 5
                ) -> Optional[dict]:
    """Classify (body, ip, asn). Returns the match dict or None."""
    if shutil.which(binary) is None:
        return None  # silently no-op if visorbait not installed
    try:
        p = subprocess.run(
            [binary, "classify", "--body-file", "-",
             "--ip", ip, "--asn", asn, "--json"],
            input=body or "", capture_output=True, text=True,
            timeout=timeout,
        )
    except Exception:
        return None
    if p.returncode == 1 or not p.stdout.strip():
        return None
    out = p.stdout.strip()
    if out == "null":
        return None
    try:
        return json.loads(out)
    except Exception:
        return None
