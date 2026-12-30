# visorbait

**Deterministic honeypot fleet classifier and embedded signature database for AI and ML infrastructure scanners.**

Honeypot fleets mimic open ML dashboards and return identical bait payloads across thousands of probe ports, polluting verified-finding ledgers. `visorbait` provides a single Go CLI with an embedded `data/fleets.json` signature database and a four-signal classifier so scanners filter known bait before recording findings.

```text
+-------------------------------------------------------------------+
|  INPUT: response body / stdin | optional --ip | optional --asn    |
|         OR live URL via `visorbait check --url <url>` (1 GET)     |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|  Signature DB: ~/.visorbait/fleets.json (override)                |
|                else embedded data/fleets.json (1 seeded fleet)    |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|  4-Signal Classifier:                                             |
|  body SHA-256 [high] | IP [high] | >=2 markers [medium] | ASN [low]|
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|  OUTPUT: text (exit 0 match / 1 clean) OR --json (object / null)  |
+-------------------------------------------------------------------+
```

## Quick Start

Requires Go 1.22 or later.

```bash
git clone https://github.com/Nicholas-Michael-Kloster/visorbait.git
cd visorbait && go build -o visorbait .
./visorbait list
```

Classify offline response bodies or check a single authorized endpoint:

```bash
# Offline classification from stdin (zero network calls)
printf '{"salt":"wW0sffoqsk.EM","msg":"VULNERABLE -version"}' | ./visorbait classify --body-file -
# HONEYPOT AS63949 [medium]  reasons: markers=2/3

# Structured JSON output with ASN signal
printf '{"salt":"wW0sffoqsk.EM","msg":"VULNERABLE -version"}' | ./visorbait classify --body-file - --asn AS63949 --json
# {"fleet":"AS63949","confidence":"medium","reasons":["markers=2/3","asn-match"]}

# Seed a newly observed fleet into ~/.visorbait/fleets.json
./visorbait seed --name DEMO-FLEET --body-file captured.txt --markers "marker-a,marker-b" --desc "Observed bait"

# Single HTTP GET check (authorized targets only)
./visorbait check --url http://198.51.100.42:12207/api/version
```

Or install with Go:

```bash
go install github.com/Nicholas-Michael-Kloster/visorbait@latest
```

## Classifier Model

`classify` evaluates every fleet entry in order and returns the first match with its highest triggered confidence level:

| Signal | Reason Tag | Confidence |
| :--- | :--- | :--- |
| Exact SHA-256 of response body matches `body_hashes` | `body-hash-exact` | `high` |
| Candidate IP matches `ips` | `ip-known` | `high` |
| At least 2 substrings from `markers` co-occur in body | `markers=K/N` | `medium` |
| Candidate ASN matches `asns` (case-insensitive) | `asn-match` | `low` |

**Exit code contract:**
- Plain text `classify`: exits `0` on honeypot match, `1` on clean (`no match`), `2` on I/O or usage error.
- `--json` `classify`: prints a JSON match object or `null` and exits `0` (`2` on error).

## Python Bridge

`bridge.py` wraps the compiled Go binary over `stdin`/`stdout` with zero external Python dependencies:

```python
from bridge import is_honeypot

match = is_honeypot(response_body, ip="203.0.113.10", asn="AS63949")
if match is not None:
    print(f"skip honeypot {match['fleet']} ({match['confidence']})")
```

## Failure Boundaries (What Is Not Claimed)

- **Seeded coverage:** The embedded `data/fleets.json` ships with one documented fleet (`AS63949`, 3 markers, 1 ASN). Operators add local fleets via `visorbait seed` or by editing `~/.visorbait/fleets.json`.
- **Two-marker threshold:** A single marker substring in a response body does not trigger a match; at least two distinct markers from the same fleet must co-occur unless an exact SHA-256, IP, or ASN signal matches.
- **Body read cap on `check`:** `visorbait check` reads at most 32 KiB of the HTTP response body from a single GET request and performs zero authentication or exploit steps.
- **Silent fallback in `bridge.py`:** `is_honeypot()` returns `None` if the `visorbait` binary is not on `PATH` or times out.

## Verification

```bash
go vet ./...
go test -race ./...
python3 -m py_compile bridge.py
```

## Authorized Use & Scope

`classify`, `list`, and `seed` run offline with zero network calls. Only point `visorbait check` at hosts you own or have explicit written authorization to assess. Non-clinical computational security tooling only (`advisory_only=True`, `clinical_action_authorized=False`).

## Related Tools

- [aimap](https://github.com/Nicholas-Michael-Kloster/aimap) - AI/ML infrastructure fingerprint and deep-enumeration scanner
- [VisorBishop](https://github.com/Nicholas-Michael-Kloster/VisorBishop) - AI observability tier fingerprinter
- [VisorGraph](https://github.com/Nicholas-Michael-Kloster/VisorGraph) - cert-pivot and topology recon graph engine
- [spectral](https://github.com/Nicholas-Michael-Kloster/spectral) - deterministic AI/LLM artifact scanner

## License

[MIT](LICENSE)

---

*Nuclide Research |||*
