# visorbait

Canonical honeypot intelligence for AI/ML infrastructure scanners.

Subscriber model: maintain a shared signature database of known honeypot
fleets so every recon tool can filter bait responses before promoting
them to a "verified unauth" finding. Saves every operator from
re-discovering the same fleets one platform sweep at a time.

The inverse of VirusTotal: instead of "is this thing malware?",
"is this thing fake infrastructure pretending to be the platform I am
scanning for?"

Part of the NuClide Visor* tool lineup (VisorRoam, VisorCAS, VisorLog,
VisorGraph, VisorPlus, VisorScuba, VisorAgent).

## Install

Requires Go 1.22+.

```
go install github.com/Nicholas-Michael-Kloster/visorbait@latest
```

Or build from source:

```
git clone https://github.com/Nicholas-Michael-Kloster/visorbait ~/visorbait
cd ~/visorbait && go build -o visorbait .
```

## Use

### Classify a body

```
$ cat suspicious-response.json | visorbait classify --body-file -
HONEYPOT AS63949 [medium]  reasons: markers=3/3

$ visorbait classify --body-file body.txt --asn AS63949 --json
{"fleet":"AS63949","confidence":"high","reasons":["markers=3/3","asn-match"]}
```

Exit code is 0 on match, 1 on no-match. Lets you compose with shell:

```
if visorbait classify --body-file body.txt > /dev/null; then
  echo "skip: honeypot"
fi
```

### Check a live URL (single GET)

```
$ visorbait check --url http://198.51.100.42:12207/api/version
http://198.51.100.42:12207/api/version -> 200  HONEYPOT AS63949 [medium]
  reasons: markers=3/3
```

### Inspect the signature DB

```
$ visorbait list
visorbait DB version=0.1 updated=2026-06-07  1 fleet(s)

  AS63949
    Akamai/Linode/Aliyun residential-range honeypot fleet. Emits identical
    bait JSON containing the shared crypt salt 'wW0sffoqsk.EM' and a
    'VULNERABLE -version' marker across many probe endpoints.
    markers=3  body_hashes=0  ips=0  asns=1
```

### Seed a new fleet

```
$ visorbait seed --name FOO-FLEET --body-file captured-bait.txt \
                 --markers "honeypot-string-1,honeypot-string-2" \
                 --desc "Found during MLflow sweep, 2026-XX-XX" \
                 --source "your-handle"
seeded FOO-FLEET (hash=...) into ~/.visorbait/fleets.json
```

The user-local DB at `~/.visorbait/fleets.json` shadows the embedded one.
You can edit it directly to add ASN ranges, IP lists, additional hashes.

## Classifier model

A body is classified as a honeypot when any of:

| Signal | Confidence |
|---|---|
| Body sha256 exact-matches a known bait hash | **high** |
| Candidate IP is in a known honeypot IP list | **high** |
| 2+ marker substrings co-occur in the body | **medium** |
| Candidate ASN matches a fleet ASN (no body signal) | **low** |

Falsifiability: a clean body returns null. The script's exit code lets
shell scripts gate on match status.

## Integration: Python bridge

Scanners written in Python can call visorbait via subprocess:

```python
import subprocess, json

def is_honeypot(body: str, ip: str = "", asn: str = "") -> dict | None:
    p = subprocess.run(
        ["visorbait", "classify", "--body-file", "-",
         "--ip", ip, "--asn", asn, "--json"],
        input=body, capture_output=True, text=True, timeout=5,
    )
    if p.returncode == 1:
        return None
    return json.loads(p.stdout)
```

See `bridge.py` in this repo for the canonical helper.

## Contributing a fleet signature

If you encounter a honeypot fleet in your own sweeps:

1. Capture a representative bait body (`curl -sk URL > captured.txt`)
2. Identify the markers — substrings that distinguish the family from
   legitimate responses (shared salt, fake credential lines, signature
   error strings, distinctive port distribution)
3. `visorbait seed --name <FLEET-NAME> --body-file captured.txt --markers "..."`
4. Submit a PR with the updated `data/fleets.json`

## Why this exists

During a NuClide sweep of Ray Dashboards, all seven "open Ray
Dashboard" candidates that responded turned out to be honeypots from
the AS63949 fleet — the same fleet documented in prior NuClide
research. Without a shared filter, every scanner has to learn the
fleet from scratch and risks bothering the wrong abuse contacts. The
discipline of codifying honeypot signatures keeps the verified-finding
ledger honest.

## License

MIT
