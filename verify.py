#!/usr/bin/env python3
"""Zero-dependency standalone verifier for the Sophos Live Pre-Committed Ledger.

Verifies Genesis H0, hash-chain continuity, pre-gate RFC 3161 timestamps against
HARDCODED authentic public TSA root CAs (DigiCert, Sectigo, GitHub, Sigstore —
never loading untrusted roots from the ledger tree and independent of OS CA paths),
code-SHA pinning across prereg + TSA-stamped addenda, anti-cherry-picking calendar
completeness, strict per-day reveal payload schemas, and settled daily_pnl.csv bounds.

Run with standard Python 3 + OpenSSL (no external packages required):
    python3 verify.py          # verifies all active live ledgers (nyiso, caiso)
    python3 verify.py nyiso    # verifies NYISO Virtuals ledger
    python3 verify.py caiso    # verifies CAISO 4h BESS ledger
    python3 verify.py pjm      # inspects legacy aborted pre-Day-1 PJM prereg
"""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

_OPENSSL_MONTHS: dict[str, int] = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


class _UsDstTz(dt.tzinfo):
    """Pure-Python US DST fallback (2007+ rules) for stock Windows Python lacking `tzdata`."""

    def __init__(self, name: str, std_hours: int, std_abbr: str, dst_abbr: str) -> None:
        self._name = name
        self._std = dt.timedelta(hours=std_hours)
        self._dst = dt.timedelta(hours=std_hours + 1)
        self._std_abbr = std_abbr
        self._dst_abbr = dst_abbr

    @staticmethod
    def _nth_sunday(year: int, month: int, n: int) -> dt.date:
        first = dt.date(year, month, 1)
        offset = (6 - first.weekday()) % 7
        return first + dt.timedelta(days=offset + 7 * (n - 1))

    def _is_dst(self, d: dt.datetime | None) -> bool:
        if d is None:
            return False
        start = dt.datetime.combine(self._nth_sunday(d.year, 3, 2), dt.time(2, 0))
        end = dt.datetime.combine(self._nth_sunday(d.year, 11, 1), dt.time(2, 0))
        naive = d.replace(tzinfo=None)
        if start <= naive < end:
            if end - dt.timedelta(hours=1) <= naive < end and getattr(d, "fold", 0) == 1:
                return False
            return True
        return False

    def utcoffset(self, d: dt.datetime | None) -> dt.timedelta:
        return self._dst if self._is_dst(d) else self._std

    def dst(self, d: dt.datetime | None) -> dt.timedelta:
        return dt.timedelta(hours=1) if self._is_dst(d) else dt.timedelta(0)

    def tzname(self, d: dt.datetime | None) -> str:
        return self._dst_abbr if self._is_dst(d) else self._std_abbr


_US_TZ_FALLBACKS: dict[str, tuple[int, str, str]] = {
    "America/New_York": (-5, "EST", "EDT"),
    "America/Chicago": (-6, "CST", "CDT"),
    "America/Los_Angeles": (-8, "PST", "PDT"),
}


def _resolve_tz(tz_name: str) -> dt.tzinfo:
    try:
        return ZoneInfo(tz_name)
    except ZoneInfoNotFoundError:
        if tz_name.upper() in ("UTC", "ETC/UTC"):
            return dt.timezone.utc
        if tz_name in _US_TZ_FALLBACKS:
            std_h, std_a, dst_a = _US_TZ_FALLBACKS[tz_name]
            return _UsDstTz(tz_name, std_h, std_a, dst_a)
        raise RuntimeError(
            f"Timezone '{tz_name}' unavailable (install Python package `tzdata` on Windows: `pip install tzdata`)."
        ) from None


def _openssl_bin() -> str:
    """Prefer OpenSSL 3 over macOS LibreSSL when Homebrew OpenSSL is installed."""
    for cand in ("/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl"):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return "openssl"


CAISO_POLICY_HEADER = "operating_day,hour_utc,location,dam_spp,term_val,mu_cyc,n_soc_bins,nu_next"
UTC_ORDER_HEADER = "operating_day,hour,source,sink,mw,max_bid_spread,tag"
_ADDENDUM_SHA_RE = re.compile(
    r"^\s*-\s*\*\*(?!Previous\b)[^*\n]*(?:Running Code SHA|Pinned Code Commit)[^*\n]*\*\*:?\s*`([0-9a-fA-F]{40})`",
    flags=re.IGNORECASE | re.MULTILINE,
)

# Hardcoded authentic public TSA trust anchors: authority -> (root_ca_pem, untrusted_intermediate_pem).
# Fingerprints (SHA-256) independently cross-checkable against Mozilla NSS / GitHub / Sigstore:
#   digicert : DigiCert Trusted Root G4         55:2F:7B:DC:F1:A7:AF:9E:6C:E6:72:01:7F:4F:12:AB:F7:72:40:C7:8E:76:1A:C2:03:D1:D9:D2:0A:C8:99:88
#   sectigo  : USERTrust RSA Certification Auth E7:93:C9:B0:2F:D8:AA:13:E2:1C:31:22:8A:CC:B0:81:19:64:3B:74:9C:89:89:64:B1:74:6D:46:C3:D4:CB:D2
#   github   : GitHub Internal Services Root    DC:64:D3:AF:9F:D4:6D:D8:40:48:69:35:C9:03:98:6D:06:ED:D3:57:88:76:96:96:D2:F1:45:D3:8B:7F:78:87
#   sigstore : sigstore-tsa-selfsigned          2A:CA:8F:EA:5D:3C:E4:8B:01:CC:77:07:62:93:C2:80:E6:C2:3F:FE:44:03:47:57:EE:78:33:CA:9F:45:D6:33
# Auto-extracted authentic public TSA root PEMs (verified via openssl x509)
PINNED_TSA_ROOTS: dict[str, tuple[str, str]] = {
    "digicert": (
        """-----BEGIN CERTIFICATE-----
MIIFkDCCA3igAwIBAgIQBZsbV56OITLiOQe9p3d1XDANBgkqhkiG9w0BAQwFADBi
MQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3
d3cuZGlnaWNlcnQuY29tMSEwHwYDVQQDExhEaWdpQ2VydCBUcnVzdGVkIFJvb3Qg
RzQwHhcNMTMwODAxMTIwMDAwWhcNMzgwMTE1MTIwMDAwWjBiMQswCQYDVQQGEwJV
UzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3d3cuZGlnaWNlcnQu
Y29tMSEwHwYDVQQDExhEaWdpQ2VydCBUcnVzdGVkIFJvb3QgRzQwggIiMA0GCSqG
SIb3DQEBAQUAA4ICDwAwggIKAoICAQC/5pBzaN675F1KPDAiMGkz7MKnJS7JIT3y
ithZwuEppz1Yq3aaza57G4QNxDAf8xukOBbrVsaXbR2rsnnyyhHS5F/WBTxSD1If
xp4VpX6+n6lXFllVcq9ok3DCsrp1mWpzMpTREEQQLt+C8weE5nQ7bXHiLQwb7iDV
ySAdYyktzuxeTsiT+CFhmzTrBcZe7FsavOvJz82sNEBfsXpm7nfISKhmV1efVFiO
DCu3T6cw2Vbuyntd463JT17lNecxy9qTXtyOj4DatpGYQJB5w3jHtrHEtWoYOAMQ
jdjUN6QuBX2I9YI+EJFwq1WCQTLX2wRzKm6RAXwhTNS8rhsDdV14Ztk6MUSaM0C/
CNdaSaTC5qmgZ92kJ7yhTzm1EVgX9yRcRo9k98FpiHaYdj1ZXUJ2h4mXaXpI8OCi
EhtmmnTK3kse5w5jrubU75KSOp493ADkRSWJtppEGSt+wJS00mFt6zPZxd9LBADM
fRyVw4/3IbKyEbe7f/LVjHAsQWCqsWMYRJUadmJ+9oCw++hkpjPRiQfhvbfmQ6QY
uKZ3AeEPlAwhHbJUKSWJbOUOUlFHdL4mrLZBdd56rF+NP8m800ERElvlEFDrMcXK
chYiCd98THU/Y+whX8QgUWtvsauGi0/C1kVfnSD8oR7FwI+isX4KJpn15GkvmB0t
9dmpsh3lGwIDAQABo0IwQDAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIB
hjAdBgNVHQ4EFgQU7NfjgtJxXWRM3y5nP+e6mK4cD08wDQYJKoZIhvcNAQEMBQAD
ggIBALth2X2pbL4XxJEbw6GiAI3jZGgPVs93rnD5/ZpKmbnJeFwMDF/k5hQpVgs2
SV1EY+CtnJYYZhsjDT156W1r1lT40jzBQ0CuHVD1UvyQO7uYmWlrx8GnqGikJ9yd
+SeuMIW59mdNOj6PWTkiU0TryF0Dyu1Qen1iIQqAyHNm0aAFYF/opbSnr6j3bTWc
fFqK1qI4mfN4i/RN0iAL3gTujJtHgXINwBQy7zBZLq7gcfJW5GqXb5JQbZaNaHqa
sjYUegbyJLkJEVDXCLG4iXqEI2FCKeWjzaIgQdfRnGTZ6iahixTXTBmyUEFxPT9N
cCOGDErcgdLMMpSEDQgJlxxPwO5rIHQw0uA5NBCFIRUBCOhVMt5xSdkoF1BN5r5N
0XWs0Mr7QbhDparTwwVETyw2m+L64kW4I1NsBm9nVX9GtUw/bihaeSbSpKhil9Ie
4u1Ki7wb/UdKDd9nZn6yW0HQO+T0O/QEY+nvwlQAUaCKKsnOeMzV6ocEGLPOr0mI
r/OSmbaz5mEP0oUA51Aa5BuVnRmhuZyxm7EAHu/QD09CbMkKvO5D+jpxpchNJqU1
/YldvIViHTLSoCtU7ZpXwdv6EM8Zt4tKG48BtieVU+i2iW1bvGjUI+iLUaJW+fCm
gKDWHrO8Dw9TdSmq6hN35N6MgSGtBxBHEa2HPQfRdbzP82Z+
-----END CERTIFICATE-----
""",
        """""",
    ),
    "sectigo": (
        """-----BEGIN CERTIFICATE-----
MIIF3jCCA8agAwIBAgIQAf1tMPyjylGoG7xkDjUDLTANBgkqhkiG9w0BAQwFADCB
iDELMAkGA1UEBhMCVVMxEzARBgNVBAgTCk5ldyBKZXJzZXkxFDASBgNVBAcTC0pl
cnNleSBDaXR5MR4wHAYDVQQKExVUaGUgVVNFUlRSVVNUIE5ldHdvcmsxLjAsBgNV
BAMTJVVTRVJUcnVzdCBSU0EgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkwHhcNMTAw
MjAxMDAwMDAwWhcNMzgwMTE4MjM1OTU5WjCBiDELMAkGA1UEBhMCVVMxEzARBgNV
BAgTCk5ldyBKZXJzZXkxFDASBgNVBAcTC0plcnNleSBDaXR5MR4wHAYDVQQKExVU
aGUgVVNFUlRSVVNUIE5ldHdvcmsxLjAsBgNVBAMTJVVTRVJUcnVzdCBSU0EgQ2Vy
dGlmaWNhdGlvbiBBdXRob3JpdHkwggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIK
AoICAQCAEmUXNg7D2wiz0KxXDXbtzSfTTK1Qg2HiqiBNCS1kCdzOiZ/MPans9s/B
3PHTsdZ7NygRK0faOca8Ohm0X6a9fZ2jY0K2dvKpOyuR+OJv0OwWIJAJPuLodMkY
tJHUYmTbf6MG8YgYapAiPLz+E/CHFHv25B+O1ORRxhFnRghRy4YUVD+8M/5+bJz/
Fp0YvVGONaanZshyZ9shZrHUm3gDwFA66Mzw3LyeTP6vBZY1H1dat//O+T23LLb2
VN3I5xI6Ta5MirdcmrS3ID3KfyI0rn47aGYBROcBTkZTmzNg95S+UzeQc0PzMsNT
79uq/nROacdrjGCT3sTHDN/hMq7MkztReJVni+49Vv4M0GkPGw/zJSZrM233bkf6
c0Plfg6lZrEpfDKEY1WJxA3Bk1QwGROs0303p+tdOmw1XNtB1xLaqUkL39iAigmT
Yo61Zs8liM2EuLE/pDkP2QKe6xJMlXzzawWpXhaDzLhn4ugTncxbgtNMs+1b/97l
c6wjOy0AvzVVdAlJ2ElYGn+SNuZRkg7zJn0cTRe8yexDJtC/QV9AqURE9JnnV4ee
UB9XVKg+/XRjL7FQZQnmWEIuQxpMtPAlR1n6BB6T1CZGSlCBst6+eLf8ZxXhyVeE
Hg9j1uliutZfVS7qXMYoCAQlObgOK6nyTJccBz8NUvXt7y+CDwIDAQABo0IwQDAd
BgNVHQ4EFgQUU3m/WqorSs9UgOHYm8Cd8rIDZsswDgYDVR0PAQH/BAQDAgEGMA8G
A1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQEMBQADggIBAFzUfA3P9wF9QZllDHPF
Up/L+M+ZBn8b2kMVn54CVVeWFPFSPCeHlCjtHzoBN6J2/FNQwISbxmtOuowhT6KO
VWKR82kV2LyI48SqC/3vqOlLVSoGIG1VeCkZ7l8wXEskEVX/JJpuXior7gtNn3/3
ATiUFJVDBwn7YKnuHKsSjKCaXqeYalltiz8I+8jRRa8YFWSQEg9zKC7F4iRO/Fjs
8PRF/iKz6y+O0tlFYQXBl2+odnKPi4w2r78NBc5xjeambx9spnFixdjQg3IM8WcR
iQycE0xyNN+81XHfqnHd4blsjDwSXWXavVcStkNr/+XeTWYRUc+ZruwXtuhxkYze
Sf7dNXGiFSeUHM9h4ya7b6NnJSFd5t0dCy5oGzuCr+yDZ4XUmFF0sbmZgIn/f3gZ
XHlKYC6SQK5MNyosycdiyA5d9zZbyuAlJQG03RoHnHcAP9Dc1ew91Pq7P8yF1m9/
qS3fuQL39ZeatTXaw2ewh0qpKJ4jjv9cJ2vhsE/zB+4ALtRZh8tSQZXq9EfX7mRB
VXyNWQKV3WKdwrnuWih0hKWbt5DHDAff9Yk2dDLWKMGwsAvgnEzDHNb842m1R0aB
L6KCq9NjRHDEjf8tM7qtj3u1cIiuPhnPQCjY/MiQu12ZIvVS5ljFH4gxQ+6IHdfG
jjxDah2nGN59PRbxYvnKkKj9
-----END CERTIFICATE-----
""",
        """""",
    ),
    "github": (
        """-----BEGIN CERTIFICATE-----
MIIB9TCCAXqgAwIBAgIUNFryA06EHDIcd5EIbe8swbl9OY4wCgYIKoZIzj0EAwMw
ODEVMBMGA1UEChMMR2l0SHViLCBJbmMuMR8wHQYDVQQDExZJbnRlcm5hbCBTZXJ2
aWNlcyBSb290MB4XDTIzMDgwNzEyMDAwMFoXDTMzMDgwNDEyMDAwMFowODEVMBMG
A1UEChMMR2l0SHViLCBJbmMuMR8wHQYDVQQDExZJbnRlcm5hbCBTZXJ2aWNlcyBS
b290MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEXYaXx4H0oNuVP/2cfydA3oaafvvk
kkgb5hbL8/j/BO25S7uTmDOCA5e4QLLWCKFuc+xp2j14tCH4WmHzMUDvf2tXtInV
liY5wZgQMM9L6klo/IwA9x4omdcjnT+kKJAjo0UwQzAOBgNVHQ8BAf8EBAMCAQYw
EgYDVR0TAQH/BAgwBgEB/wIBAjAdBgNVHQ4EFgQUfFJ5/6rhfHEZPnXAhrQLhGkJ
JMwwCgYIKoZIzj0EAwMDaQAwZgIxAPzXsV+eokrqOHSQZH/XhhHE1slOscKy3DQp
YpYJ1AWmJ2lJu/XOmubBX5s7apllUwIxALw2Ts8CDACiK42UymC8fk6sbNfoXUAW
qdyKTVt2Lst+wNdkRniGvx7jT65BKTkcsQ==
-----END CERTIFICATE-----
""",
        """-----BEGIN CERTIFICATE-----
MIICIzCCAaqgAwIBAgIUV6RuWoIW3oAxXsBlhlJT+q2m99swCgYIKoZIzj0EAwMw
ODEVMBMGA1UEChMMR2l0SHViLCBJbmMuMR8wHQYDVQQDExZJbnRlcm5hbCBTZXJ2
aWNlcyBSb290MB4XDTI2MTExOTAwMDAwMFoXDTMxMTExODAwMDAwMFowMjEVMBMG
A1UEChMMR2l0SHViLCBJbmMuMRkwFwYDVQQDExBUU0EgaW50ZXJtZWRpYXRlMHYw
EAYHKoZIzj0CAQYFK4EEACIDYgAEB0lamfbH/7Hw062FpWjMAR6/I4AsIlJxx/fW
ioM5bbAfAfun73LPtK3/w4mCzpsxLQ+npl1Njo5lM/gCcaO6+JGYamvqBkOCMo0/
YDcNwp79BqNwaUAxR8rHnsH5upL9o3sweTAOBgNVHQ8BAf8EBAMCAQYwEwYDVR0l
BAwwCgYIKwYBBQUHAwgwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4EFgQUWdyM
J00qvj59aXPqWD28zZBPfDIwHwYDVR0jBBgwFoAUfFJ5/6rhfHEZPnXAhrQLhGkJ
JMwwCgYIKoZIzj0EAwMDZwAwZAIweD4Pxw+E1NHAjoUxOShyzbTY9UjfrnCJW/DC
e251JCIevgvecaXR84Z4BIcSFKWXAjAYXg/aaiygFUCxl2g32b3KIwIcDXfawsVu
z+99UoqAw627Doa/3BsGXcsnYkRPuNc=
-----END CERTIFICATE-----
""",
    ),
    "sigstore": (
        """-----BEGIN CERTIFICATE-----
MIIB9zCCAXygAwIBAgIUV7f0GLDOoEzIh8LXSW80OJiUp14wCgYIKoZIzj0EAwMw
OTEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MSAwHgYDVQQDExdzaWdzdG9yZS10c2Et
c2VsZnNpZ25lZDAeFw0yNTA0MDgwNjU5NDNaFw0zNTA0MDYwNjU5NDNaMDkxFTAT
BgNVBAoTDHNpZ3N0b3JlLmRldjEgMB4GA1UEAxMXc2lnc3RvcmUtdHNhLXNlbGZz
aWduZWQwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAQUQNtfRT/ou3YATa6wB/kKTe70
cfJwyRIBovMnt8RcJph/COE82uyS6FmppLLL1VBPGcPfpQPYJNXzWwi8icwhKQ6W
/Qe2h3oebBb2FHpwNJDqo+TMaC/tdfkv/ElJB72jRTBDMA4GA1UdDwEB/wQEAwIB
BjASBgNVHRMBAf8ECDAGAQH/AgEAMB0GA1UdDgQWBBSY7AHvf7tR/9SVHm+KiJhT
B4nOvzAKBggqhkjOPQQDAwNpADBmAjEAwGEGrfGZR1cen1R8/DTVMI943LssZmJR
tDp/i7SfGHmGRP6gRbuj9vOK3b67Z0QQAjEAuT2H673LQEaHTcyQSZrkp4mX7Wwk
mF+sVbkYY5mXN+RMH13KUEHHOqASaemYWK/E
-----END CERTIFICATE-----
""",
        """""",
    ),
}


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def salted_leaf(bid_bytes: bytes, salt_hex: str) -> str:
    return hashlib.sha256(bytes.fromhex(salt_hex) + hashlib.sha256(bid_bytes).digest()).hexdigest()


def _parse_openssl_ts(raw_t: str) -> dt.datetime | None:
    m = re.match(
        r"^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?\s+(\d{4})\s+(?:GMT|UTC)$",
        raw_t.strip(),
    )
    if not m:
        return None
    mon = _OPENSSL_MONTHS.get(m.group(1))
    if mon is None:
        return None
    frac = (m.group(6) or "")[:6].ljust(6, "0")
    try:
        return dt.datetime(
            int(m.group(7)),
            mon,
            int(m.group(2)),
            int(m.group(3)),
            int(m.group(4)),
            int(m.group(5)),
            int(frac),
            tzinfo=dt.timezone.utc,
        )
    except ValueError:
        return None


def _extract_signed_tst_der(tsr_path: Path) -> bytes | None:
    """Strip unsigned outer PKIStatusInfo and return ONLY the CMS-signed TimeStampToken DER."""
    res = subprocess.run(
        [_openssl_bin(), "ts", "-reply", "-in", str(tsr_path), "-token_out"],
        capture_output=True,
        check=False,
    )
    if res.returncode != 0 or not res.stdout:
        return None
    return res.stdout


def parse_tsr(tsr_path: Path) -> tuple[bool, dt.datetime | None, str, str]:
    """Parse TSTInfo STRICTLY from the CMS-signed TimeStampToken (immune to unsigned PKIStatusInfo injection)."""
    tok_der = _extract_signed_tst_der(tsr_path)
    if not tok_der:
        return False, None, "", ""
    with tempfile.TemporaryDirectory() as tmpdir:
        tok_path = Path(tmpdir) / "token.der"
        tok_path.write_bytes(tok_der)
        res = subprocess.run(
            [_openssl_bin(), "ts", "-reply", "-in", str(tok_path), "-token_in", "-text"],
            capture_output=True,
            text=True,
            check=False,
        )
    if res.returncode != 0:
        return False, None, "", ""
    out = res.stdout
    idx = out.find("TST info:")
    if idx < 0:
        return False, None, "", ""
    tst = out[idx:]
    granted = bool(re.search(r"^Status:\s*Granted", out[:idx], flags=re.MULTILINE))
    m_alg = re.search(r"^\s*Hash Algorithm:\s*([^\s\n]+)", tst, flags=re.MULTILINE)
    hash_alg = m_alg.group(1).strip().lower() if m_alg else ""
    m_time = re.search(r"^\s*Time stamp:\s*([^\n]+)", tst, flags=re.MULTILINE)
    gen_time = _parse_openssl_ts(m_time.group(1)) if m_time else None

    msg_hex = ""
    m_msg = re.search(r"Message data:\s*\n((?:\s+[0-9a-fA-F]{4}\s+-\s+[^\n]+\n?)+)", tst)
    if m_msg:
        toks = []
        for line in m_msg.group(1).splitlines():
            ml = re.match(r"\s+[0-9a-fA-F]{4}\s+-\s+([0-9a-fA-F\s-]+?)(?:\s{2,}|$)", line)
            if ml:
                toks.extend(re.findall(r"[0-9a-fA-F]{2}", ml.group(1)))
        msg_hex = "".join(toks).lower()
    return granted, gen_time, msg_hex, hash_alg


def verify_tsr_pinned(
    target_file: Path,
    tsr_path: Path,
    gen_time_utc: dt.datetime | None,
) -> tuple[bool, str, str]:
    """Cryptographically verify the CMS-signed TimeStampToken strictly against the 4 hardcoded roots.

    Strips unsigned PKIStatusInfo (`-token_out` / `-token_in`) and uses `-attime <genTime>` so
    historical tokens remain verifiable after signer leaf expiry while rejecting forged roots.
    Returns `(ok, authority_name, error_msg)`.
    """
    tok_der = _extract_signed_tst_der(tsr_path)
    if not tok_der:
        return False, "", "failed to extract signed TimeStampToken from .tsr"
    last_err = "no pinned TSA root verified this token"
    attime_args = ["-attime", str(int(gen_time_utc.timestamp()))] if gen_time_utc is not None else []
    openssl = _openssl_bin()
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        tok_path = tmp / "token.der"
        tok_path.write_bytes(tok_der)
        for auth_name, (root_pem, inter_pem) in PINNED_TSA_ROOTS.items():
            ca_path = tmp / f"{auth_name}_ca.pem"
            ca_path.write_text(root_pem, encoding="utf-8")
            cmd = [
                openssl, "ts", "-verify",
                "-data", str(target_file),
                "-in", str(tok_path),
                "-token_in",
                "-CAfile", str(ca_path),
                *attime_args,
            ]
            if inter_pem.strip():
                un_path = tmp / f"{auth_name}_inter.pem"
                un_path.write_text(inter_pem, encoding="utf-8")
                cmd.extend(["-untrusted", str(un_path)])
            res = subprocess.run(cmd, capture_output=True, text=True, check=False)
            stderr_lo = (res.stderr or "").lower()
            # Fallback only if an older LibreSSL lacks -attime
            if res.returncode != 0 and attime_args and any(
                k in stderr_lo for k in ("unknown option", "unrecognized flag", "invalid option")
            ):
                cmd_no_at = [c for c in cmd if c not in attime_args]
                res = subprocess.run(cmd_no_at, capture_output=True, text=True, check=False)
            if res.returncode == 0 and "Verification: OK" in res.stdout:
                return True, auth_name, ""
            err_txt = (res.stderr or res.stdout or "").strip()
            if err_txt:
                last_err = err_txt.splitlines()[-1]
    return False, "", last_err


def _is_clean_sha(sha: object) -> bool:
    return isinstance(sha, str) and bool(re.fullmatch(r"[0-9a-fA-F]{40}", sha))


def _validate_reveal_payload(
    op_day: str,
    bid_bytes: bytes,
    cdata: dict[str, object],
    expected_iso: str,
    tz_local: dt.tzinfo,
    allowed_locations: set[str],
    allowed_corridors: set[str] | None = None,
    risk_limits: dict[str, object] | None = None,
) -> tuple[int, list[str]]:
    """Strictly validate revealed bids.csv schema, timestamps, hubs/corridors, caps, finiteness & row count."""
    errs: list[str] = []
    rl = risk_limits or {}
    text = bid_bytes.decode("utf-8", errors="replace").strip()
    non_empty = [ln for ln in text.splitlines() if ln.strip()]
    if not non_empty:
        return 0, [f"{op_day}: empty revealed bids.csv"]

    if non_empty[0].startswith("NO_TRADE"):
        if len(non_empty) != 1:
            errs.append(f"{op_day}: NO_TRADE reveal contains unexpected extra lines ({len(non_empty)})")
        if not re.fullmatch(rf"NO_TRADE,operating_day={re.escape(op_day)}(?:,reason=[^,\s]+)?", non_empty[0]):
            errs.append(f"{op_day}: NO_TRADE reveal header malformed or operating_day mismatch")
        return 0, errs

    header = non_empty[0]
    data_lines = non_empty[1:]
    instrument = str(cdata.get("instrument", "")).upper()
    is_caiso = expected_iso == "CAISO" or "CAISO" in instrument

    if is_caiso:
        if header != CAISO_POLICY_HEADER:
            errs.append(f"{op_day}: unexpected CAISO policy CSV header '{header[:80]}'")
            return len(data_lines), errs
        expected_bins = int(rl["n_soc_bins"]) if rl.get("n_soc_bins") is not None else None
        seen_keys: set[tuple[str, str]] = set()
        for idx, ln in enumerate(data_lines, start=1):
            parts = ln.split(",")
            if len(parts) != 8:
                errs.append(f"{op_day}: CAISO row {idx} malformed ({len(parts)} cols != 8)")
                break
            r_day, h_str, loc, dam_s, tv_s, mu_s, nbins_s, nu_s = parts
            if r_day != op_day:
                errs.append(f"{op_day}: CAISO row {idx} operating_day '{r_day}' != '{op_day}'")
                break
            try:
                h_utc = dt.datetime.fromisoformat(h_str.replace("Z", "+00:00"))
                if h_utc.tzinfo is None:
                    raise ValueError("hour_utc missing timezone")
                h_utc = h_utc.astimezone(dt.timezone.utc)
            except Exception as exc:
                errs.append(f"{op_day}: CAISO row {idx} invalid hour_utc '{h_str}' ({exc})")
                break
            if h_utc.minute != 0 or h_utc.second != 0 or h_utc.microsecond != 0:
                errs.append(f"{op_day}: CAISO row {idx} hour_utc '{h_str}' is not top-of-hour")
                break
            h_loc_day = h_utc.astimezone(tz_local).date().isoformat()
            if h_loc_day != op_day:
                errs.append(
                    f"{op_day}: CAISO row {idx} hour_utc '{h_str}' falls on local day '{h_loc_day}' != '{op_day}' (cross-day policy overwrite rejected)"
                )
                break
            if allowed_locations and loc not in allowed_locations:
                errs.append(f"{op_day}: CAISO row {idx} location '{loc}' not in prereg corridors {sorted(allowed_locations)}")
                break
            k = (loc, h_utc.isoformat())
            if k in seen_keys:
                errs.append(f"{op_day}: CAISO duplicate (location, hour_utc) entry {k}")
                break
            seen_keys.add(k)
            try:
                dam_v, tv_v, mu_v = float(dam_s), float(tv_s), float(mu_s)
                n_bins = int(nbins_s)
                nu_vals = [float(x) for x in nu_s.split(";")]
            except Exception as exc:
                errs.append(f"{op_day}: CAISO row {idx} non-numeric field ({exc})")
                break
            if not (math.isfinite(dam_v) and math.isfinite(tv_v) and math.isfinite(mu_v)):
                errs.append(f"{op_day}: CAISO row {idx} non-finite scalar")
                break
            if mu_v < 0.0:
                errs.append(f"{op_day}: CAISO row {idx} negative mu_cyc={mu_v}")
                break
            if expected_bins is not None and n_bins != expected_bins:
                errs.append(f"{op_day}: CAISO row {idx} n_soc_bins={n_bins} != prereg {expected_bins}")
                break
            if n_bins <= 0 or len(nu_vals) != n_bins or not all(math.isfinite(v) for v in nu_vals):
                errs.append(f"{op_day}: CAISO row {idx} invalid nu_next vector (len={len(nu_vals)}, n_bins={n_bins})")
                break
        return len(data_lines), errs

    # NYISO / PJM canonical order CSV
    if header != UTC_ORDER_HEADER:
        errs.append(f"{op_day}: unexpected order CSV header '{header[:80]}'")
        return len(data_lines), errs
    max_path_mw = float(rl["max_mw_per_path"]) if rl.get("max_mw_per_path") is not None else None
    max_zone_net = float(rl["max_net_mw_per_zone_per_hour"]) if rl.get("max_net_mw_per_zone_per_hour") is not None else None
    seen_orders: set[tuple[int, str, str]] = set()
    zone_net_by_hr: dict[tuple[int, str], float] = {}
    for idx, ln in enumerate(data_lines, start=1):
        parts = ln.split(",")
        if len(parts) != 7:
            errs.append(f"{op_day}: order row {idx} malformed ({len(parts)} cols != 7)")
            break
        r_day, hr_s, src, snk, mw_s, cap_s, _tag = parts
        if r_day != op_day:
            errs.append(f"{op_day}: order row {idx} operating_day '{r_day}' != '{op_day}'")
            break
        try:
            hr = int(hr_s)
            mw = float(mw_s)
            cap = float(cap_s)
        except Exception as exc:
            errs.append(f"{op_day}: order row {idx} invalid numeric value ({exc})")
            break
        if not (0 <= hr <= 23 and math.isfinite(mw) and mw > 0.0 and math.isfinite(cap) and src and snk):
            errs.append(f"{op_day}: order row {idx} out-of-range values")
            break
        path_key = f"{src}->{snk}"
        if allowed_corridors and path_key not in allowed_corridors:
            errs.append(f"{op_day}: order row {idx} corridor '{path_key}' not in prereg corridors")
            break
        ord_key = (hr, src, snk)
        if ord_key in seen_orders:
            errs.append(f"{op_day}: duplicate order entry {ord_key}")
            break
        seen_orders.add(ord_key)
        if max_path_mw is not None and mw > max_path_mw + 0.01:
            errs.append(f"{op_day}: order row {idx} mw={mw} exceeds prereg max_mw_per_path={max_path_mw}")
            break
        zone_net_by_hr[(hr, src)] = zone_net_by_hr.get((hr, src), 0.0) - mw
        zone_net_by_hr[(hr, snk)] = zone_net_by_hr.get((hr, snk), 0.0) + mw
    if max_zone_net is not None and not errs:
        for (hr, z), net_mw in sorted(zone_net_by_hr.items()):
            if abs(net_mw) > max_zone_net + 0.1:
                errs.append(f"{op_day}: hr={hr} zone '{z}' net_mw={net_mw:.2f} exceeds prereg cap {max_zone_net}")
                break
    return len(data_lines), errs


def verify_ledger_dir(root: Path, as_of_utc: dt.datetime | None = None) -> int:
    prereg = root / "prereg.json"
    if not prereg.is_file():
        print(f"FAIL: missing {prereg}")
        return 1

    try:
        prereg_data = json.loads(prereg.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"FAIL: invalid prereg.json ({exc})")
        return 1

    raw_gate = str(prereg_data.get("gate_closure_local", "11:00:00")).strip()
    if len(raw_gate.split(":")) == 2:
        raw_gate += ":00"
    gate_t = dt.time.fromisoformat(raw_gate)
    tz_et = _resolve_tz(str(prereg_data.get("market_tz", "America/New_York")))
    expected_iso = str(prereg_data.get("iso", "PJM")).upper()
    raw_corridors = [str(x) for x in prereg_data.get("corridors", [])]
    allowed_locations = {x for x in raw_corridors if "->" not in x}
    allowed_corridors = {x for x in raw_corridors if "->" in x}
    risk_limits = prereg_data.get("risk_limits") if isinstance(prereg_data.get("risk_limits"), dict) else {}

    h0 = sha256_bytes(prereg.read_bytes())
    print(f"ISO: {expected_iso} | Gate: Day D-1 {raw_gate} {prereg_data.get('market_tz', 'America/New_York')}")
    print(f"Genesis H0 (prereg.json SHA-256): {h0}")
    expected_prev = h0
    errors: list[str] = []

    prereg_sha = prereg_data.get("code_git_sha")
    if not _is_clean_sha(prereg_sha):
        errors.append(f"prereg.json: invalid or dirty code_git_sha '{prereg_sha}'")

    # Map authorized code_git_sha -> earliest timestamp from which that SHA is authorized (UTC)
    authorized_shas: dict[str, dt.datetime] = {}
    if _is_clean_sha(prereg_sha):
        authorized_shas[str(prereg_sha).lower()] = dt.datetime.min.replace(tzinfo=dt.timezone.utc)

    prereg_tsa_dir = root / "prereg_tsa"
    prereg_tsrs = sorted(prereg_tsa_dir.glob("prereg.*.tsr")) if prereg_tsa_dir.is_dir() else []
    prereg_authorities: set[str] = set()
    win_start_str = prereg_data.get("live_window_start")
    win_end_str = prereg_data.get("live_window_end")
    w_start = dt.date.fromisoformat(str(win_start_str)) if win_start_str else None
    w_end = dt.date.fromisoformat(str(win_end_str)) if win_end_str else None
    win_cutoff = (
        dt.datetime.combine(w_start, dt.time(0, 0), tzinfo=tz_et).astimezone(dt.timezone.utc)
        if w_start is not None
        else None
    )
    for ptsr in prereg_tsrs:
        granted, gtime, msha, alg = parse_tsr(ptsr)
        if not granted or gtime is None or alg != "sha256" or msha != h0:
            errors.append(f"prereg_tsa/{ptsr.name}: invalid token/alg/SHA-256")
            continue
        crypto_ok, auth_name, crypto_err = verify_tsr_pinned(prereg, ptsr, gtime)
        if not crypto_ok:
            errors.append(f"prereg_tsa/{ptsr.name}: pinned cryptographic verify failed ({crypto_err})")
            continue
        if win_cutoff is not None and gtime >= win_cutoff:
            errors.append(f"prereg_tsa/{ptsr.name}: genTime {gtime.isoformat()} >= live_window_start {win_cutoff.isoformat()}")
            continue
        prereg_authorities.add(auth_name)
    if len(prereg_authorities) < 2:
        errors.append(f"prereg_tsa: only {len(prereg_authorities)}/2 distinct pinned trusted TSA authorities ({sorted(prereg_authorities)})")

    # Verify EVERY addendum under addenda/*.md (unstamped .md or foreign-ledger replay rejected!)
    addenda_dir = root / "addenda"
    if addenda_dir.is_dir():
        md_files = sorted(addenda_dir.glob("*.md"))
        # Map each .tsr to its longest matching .md stem to prevent dot-prefix stem collisions (F-M1)
        stems_desc = sorted((p.stem for p in md_files), key=len, reverse=True)
        tsrs_by_stem: dict[str, list[Path]] = {p.stem: [] for p in md_files}
        for tsr_f in sorted(addenda_dir.glob("*.tsr")):
            for st in stems_desc:
                if tsr_f.name.startswith(st + "."):
                    tsrs_by_stem[st].append(tsr_f)
                    break

        for md_file in md_files:
            md_bytes = md_file.read_bytes()
            md_text = md_bytes.decode("utf-8", errors="replace")
            has_h0_binding = h0.lower() in md_text.lower()
            if not has_h0_binding:
                errors.append(f"addenda/{md_file.name}: missing Genesis H0 binding ({h0[:16]}...)")
            a_sha = sha256_bytes(md_bytes)
            a_tsrs = tsrs_by_stem.get(md_file.stem, [])
            if not a_tsrs:
                errors.append(f"addenda/{md_file.name}: unstamped addendum missing RFC 3161 .tsr proofs")
                continue
            a_authorities: set[str] = set()
            a_times: list[dt.datetime] = []
            for atsr in a_tsrs:
                granted, gtime, msha, alg = parse_tsr(atsr)
                if not granted or gtime is None or alg != "sha256" or msha != a_sha:
                    errors.append(f"addenda/{atsr.name}: invalid token/alg/SHA-256")
                    continue
                crypto_ok, auth_name, crypto_err = verify_tsr_pinned(md_file, atsr, gtime)
                if not crypto_ok:
                    errors.append(f"addenda/{atsr.name}: pinned cryptographic verify failed ({crypto_err})")
                    continue
                a_authorities.add(auth_name)
                a_times.append(gtime)
            if len(a_authorities) < 2:
                errors.append(f"addenda/{md_file.name}: only {len(a_authorities)}/2 distinct pinned TSA authorities")
            elif has_h0_binding:
                eff_time = max(a_times)
                for pinned_sha in _ADDENDUM_SHA_RE.findall(md_text):
                    ps = pinned_sha.lower()
                    if ps not in authorized_shas or eff_time < authorized_shas[ps]:
                        authorized_shas[ps] = eff_time

    commits_dir = root / "commits"
    all_dirs = sorted(d for d in commits_dir.iterdir() if d.is_dir()) if commits_dir.is_dir() else []
    days: list[Path] = []
    for d in all_dirs:
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", d.name):
            errors.append(f"Invalid commits subdirectory name: {d.name}")
            continue
        if not (d / "commit.json").is_file():
            errors.append(f"{d.name}: missing commit.json")
            continue
        days.append(d)

    now_utc = as_of_utc if as_of_utc is not None else dt.datetime.now(dt.timezone.utc)
    today_local = now_utc.astimezone(tz_et).date()

    # Anti-cherry-picking completeness check: every window date whose gate has passed MUST be committed
    if w_start is not None and w_end is not None:
        committed_set = {d.name for d in days}
        cur_d = w_start
        while cur_d <= w_end:
            d_str = cur_d.isoformat()
            d_gate = dt.datetime.combine(cur_d - dt.timedelta(days=1), gate_t, tzinfo=tz_et).astimezone(dt.timezone.utc)
            if d_gate < now_utc and d_str not in committed_set:
                errors.append(f"{d_str}: missing required pre-gate commitment (gate {d_gate.isoformat()} passed)")
            cur_d += dt.timedelta(days=1)

    revealed = 0
    revealed_days: set[str] = set()
    committed_days: set[str] = set()
    commit_meta: dict[str, dict[str, object]] = {}
    for ddir in days:
        op_day = ddir.name
        op_date = dt.date.fromisoformat(op_day)
        committed_days.add(op_day)
        if w_start is not None and w_end is not None and not (w_start <= op_date <= w_end):
            errors.append(f"{op_day}: commit outside preregistered window [{w_start}..{w_end}]")

        cpath = ddir / "commit.json"
        cbytes = cpath.read_bytes()
        csha = sha256_bytes(cbytes)
        try:
            cdata = json.loads(cbytes.decode("utf-8"))
        except Exception as exc:
            errors.append(f"{op_day}: invalid commit.json ({exc})")
            continue
        commit_meta[op_day] = cdata

        if cdata.get("operating_day") != op_day:
            errors.append(f"{op_day}: payload operating_day '{cdata.get('operating_day')}' != dir '{op_day}'")
        if str(cdata.get("iso", "")).upper() != expected_iso:
            errors.append(f"{op_day}: payload iso '{cdata.get('iso')}' != prereg '{expected_iso}'")

        if cdata.get("prev_hash") != expected_prev:
            errors.append(f"{op_day}: broken prev_hash chain")
        expected_prev = csha

        d_date = op_date - dt.timedelta(days=1)
        gate_utc = dt.datetime.combine(d_date, gate_t, tzinfo=tz_et).astimezone(dt.timezone.utc)

        valid_authorities: set[str] = set()
        valid_commit_times: list[dt.datetime] = []
        for tsr in sorted(ddir.glob("commit.*.tsr")):
            granted, gtime, msha, alg = parse_tsr(tsr)
            if not granted or gtime is None or alg != "sha256" or msha != csha:
                errors.append(f"{op_day}: {tsr.name} invalid token/alg/SHA-256")
                continue
            crypto_ok, auth_name, crypto_err = verify_tsr_pinned(cpath, tsr, gtime)
            if not crypto_ok:
                errors.append(f"{op_day}: {tsr.name} pinned cryptographic verify failed ({crypto_err})")
                continue
            if gtime < gate_utc:
                valid_authorities.add(auth_name)
                valid_commit_times.append(gtime)
        if len(valid_authorities) < 2:
            errors.append(
                f"{op_day}: only {len(valid_authorities)}/2 distinct pinned valid pre-gate RFC 3161 authorities ({sorted(valid_authorities)})"
            )

        c_code_sha = cdata.get("code_git_sha")
        if not _is_clean_sha(c_code_sha):
            errors.append(f"{op_day}: invalid or dirty code_git_sha '{c_code_sha}'")
        else:
            c_sha_lo = str(c_code_sha).lower()
            if c_sha_lo not in authorized_shas:
                errors.append(f"{op_day}: code_git_sha '{c_code_sha}' not pinned by prereg.json or any verified addendum")
            else:
                auth_t = authorized_shas[c_sha_lo]
                if auth_t >= gate_utc:
                    errors.append(
                        f"{op_day}: addendum pinning '{c_code_sha}' stamped at {auth_t.isoformat()} >= gate {gate_utc.isoformat()}"
                    )
                elif valid_commit_times and auth_t > min(valid_commit_times):
                    errors.append(
                        f"{op_day}: addendum pinning '{c_code_sha}' stamped at {auth_t.isoformat()} after commit TSA {min(valid_commit_times).isoformat()}"
                    )

        rdir = root / "reveals" / op_day
        has_bids = (rdir / "bids.csv").is_file()
        has_salt = (rdir / "salt.txt").is_file()
        if has_bids != has_salt:
            errors.append(f"{op_day}: partial reveal directory (bids.csv={has_bids}, salt.txt={has_salt})")
        elif not has_bids and not has_salt:
            if op_date <= today_local - dt.timedelta(days=2):
                errors.append(f"{op_day}: missing required post-settlement reveal (op_day <= {today_local - dt.timedelta(days=2)})")
        elif has_bids and has_salt:
            revealed += 1
            revealed_days.add(op_day)
            salt = (rdir / "salt.txt").read_text(encoding="utf-8").strip()
            if not re.fullmatch(r"[0-9a-fA-F]{64}", salt):
                errors.append(f"{op_day}: invalid salt format")
                continue
            bid_bytes = (rdir / "bids.csv").read_bytes()
            if salted_leaf(bid_bytes, salt) != cdata.get("leaf_hash"):
                errors.append(f"{op_day}: revealed bids.csv + salt mismatch against committed leaf_hash")
            else:
                n_orders, payload_errs = _validate_reveal_payload(
                    op_day=op_day,
                    bid_bytes=bid_bytes,
                    cdata=cdata,
                    expected_iso=expected_iso,
                    tz_local=tz_et,
                    allowed_locations=allowed_locations,
                    allowed_corridors=allowed_corridors,
                    risk_limits=risk_limits,
                )
                errors.extend(payload_errs)
                if cdata.get("n_orders") is not None and n_orders != int(cdata["n_orders"]):
                    errors.append(f"{op_day}: revealed n_orders={n_orders} != committed {cdata.get('n_orders')}")
                if cdata.get("is_no_trade") is not None and (n_orders == 0) != bool(cdata["is_no_trade"]):
                    errors.append(f"{op_day}: revealed is_no_trade mismatch")

    # Strict validation of settled daily_pnl.csv (L-H3: mandatory once any committed day <= today_local - 2)
    pnl_csv = root / "daily_pnl.csv"
    due_settled_days = sorted(d for d in committed_days if dt.date.fromisoformat(d) <= today_local - dt.timedelta(days=2))
    has_pnl = pnl_csv.is_file() and pnl_csv.stat().st_size > 0
    if due_settled_days and not has_pnl:
        errors.append(
            f"daily_pnl.csv: missing or empty despite committed days <= {today_local - dt.timedelta(days=2)} ({due_settled_days[0]}..{due_settled_days[-1]})"
        )
    if has_pnl:
        _NON_NUMERIC_COLS = {
            "op_day", "status", "is_no_trade", "fmm_sha256", "price_sha256",
            "reason", "notes", "note", "settle_code_git_sha",
        }
        settled_days: set[str] = set()
        try:
            with pnl_csv.open("r", encoding="utf-8", newline="") as fh:
                reader = csv.DictReader(fh)
                fields = reader.fieldnames or []
                if not fields or fields[0] != "op_day":
                    errors.append(f"daily_pnl.csv: first column must be 'op_day', got {fields[:1]}")
                else:
                    if expected_iso == "CAISO" and "fmm_sha256" not in fields:
                        errors.append("daily_pnl.csv: missing mandatory CAISO provenance column 'fmm_sha256'")
                    if expected_iso == "NYISO" and "price_sha256" not in fields:
                        errors.append("daily_pnl.csv: missing mandatory NYISO provenance column 'price_sha256'")
                    prev_day = ""
                    run_cum_pnl = 0.0
                    run_cum_gmc = 0.0
                    for r_idx, row in enumerate(reader, start=1):
                        if None in row or any(v is None for v in row.values()):
                            errors.append(f"daily_pnl.csv row {r_idx}: malformed column count")
                            break
                        d_s = str(row.get("op_day", "")).strip()
                        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", d_s):
                            errors.append(f"daily_pnl.csv row {r_idx}: invalid op_day '{d_s}'")
                            break
                        if prev_day and d_s <= prev_day:
                            errors.append(f"daily_pnl.csv row {r_idx}: non-ascending/duplicate op_day '{d_s}' <= '{prev_day}'")
                            break
                        prev_day = d_s
                        settled_days.add(d_s)
                        d_o = dt.date.fromisoformat(d_s)
                        if w_start is not None and w_end is not None and not (w_start <= d_o <= w_end):
                            errors.append(f"daily_pnl.csv row {r_idx}: op_day '{d_s}' outside window [{w_start}..{w_end}]")
                        status = str(row.get("status", "")).strip().upper()
                        cmeta = commit_meta.get(d_s, {})
                        is_committed_no_trade = bool(cmeta.get("is_no_trade", False)) if d_s in commit_meta else False
                        if "status" in fields and status == "UNSCORED":
                            if d_s in committed_days:
                                errors.append(f"daily_pnl.csv row {r_idx}: committed day '{d_s}' cannot be marked UNSCORED")
                            for col, raw_v in row.items():
                                if col in _NON_NUMERIC_COLS or col.startswith("cum_") or col.endswith(("_day_oracle_$", "_end_soc")):
                                    continue
                                try:
                                    if abs(float(raw_v)) > 1e-9:
                                        errors.append(f"daily_pnl.csv row {r_idx}: UNSCORED day '{d_s}' has non-zero {col}={raw_v}")
                                        break
                                except ValueError:
                                    pass
                        elif d_s not in revealed_days:
                            errors.append(f"daily_pnl.csv row {r_idx}: settled day '{d_s}' has no verified reveal")
                        if "is_no_trade" in fields:
                            raw_nt = str(row.get("is_no_trade", "")).strip().lower()
                            if raw_nt not in ("true", "false"):
                                errors.append(f"daily_pnl.csv row {r_idx}: invalid boolean is_no_trade '{row.get('is_no_trade')}'")
                            elif d_s in commit_meta and (raw_nt == "true") != is_committed_no_trade:
                                errors.append(
                                    f"daily_pnl.csv row {r_idx}: is_no_trade={raw_nt} != commit.json ({is_committed_no_trade})"
                                )
                        if is_committed_no_trade and d_s in commit_meta:
                            for col, raw_v in row.items():
                                if col in _NON_NUMERIC_COLS or col.startswith("cum_") or col.endswith(("_day_oracle_$", "_end_soc")):
                                    continue
                                try:
                                    if abs(float(raw_v)) > 1e-9:
                                        errors.append(f"daily_pnl.csv row {r_idx}: NO_TRADE day '{d_s}' has non-zero {col}={raw_v}")
                                        break
                                except ValueError:
                                    pass
                        for h_col in ("fmm_sha256", "price_sha256"):
                            if h_col in fields:
                                h_val = str(row.get(h_col, "")).strip()
                                if not re.fullmatch(r"[0-9a-fA-F]{64}", h_val):
                                    errors.append(f"daily_pnl.csv row {r_idx}: missing or malformed {h_col}")
                        nums: dict[str, float] = {}
                        num_err = False
                        for col, raw_v in row.items():
                            if col in _NON_NUMERIC_COLS:
                                continue
                            try:
                                fv = float(raw_v)
                            except ValueError:
                                errors.append(f"daily_pnl.csv row {r_idx}: non-numeric {col}='{raw_v}'")
                                num_err = True
                                break
                            if not math.isfinite(fv):
                                errors.append(f"daily_pnl.csv row {r_idx}: non-finite {col}='{raw_v}'")
                                num_err = True
                                break
                            nums[col] = fv
                        if not num_err:
                            # Cross-check internal CSV arithmetic identities
                            if {"gross_pnl", "friction_cost", "net_pnl"}.issubset(nums):
                                if abs(nums["net_pnl"] - (nums["gross_pnl"] - nums["friction_cost"])) > 0.05:
                                    errors.append(
                                        f"daily_pnl.csv row {r_idx}: net_pnl != gross_pnl - friction_cost"
                                    )
                            hub_pnl_cols = [c for c in nums if c.endswith("_net_pnl_$") and c not in ("total_net_pnl_$", "cum_net_pnl_$")]
                            if hub_pnl_cols and "total_net_pnl_$" in nums:
                                if abs(nums["total_net_pnl_$"] - sum(nums[c] for c in hub_pnl_cols)) > 0.05:
                                    errors.append(f"daily_pnl.csv row {r_idx}: total_net_pnl_$ != sum of hub net_pnl")
                            hub_gmc_cols = [c for c in nums if c.endswith("_after_gmc_$") and c not in ("total_after_gmc_$", "cum_after_gmc_$")]
                            if hub_gmc_cols and "total_after_gmc_$" in nums:
                                if abs(nums["total_after_gmc_$"] - sum(nums[c] for c in hub_gmc_cols)) > 0.05:
                                    errors.append(f"daily_pnl.csv row {r_idx}: total_after_gmc_$ != sum of hub after_gmc")
                            if "total_net_pnl_$" in nums and "cum_net_pnl_$" in nums:
                                run_cum_pnl += nums["total_net_pnl_$"]
                                if abs(nums["cum_net_pnl_$"] - run_cum_pnl) > 0.10:
                                    errors.append(f"daily_pnl.csv row {r_idx}: cum_net_pnl_$ inconsistent with running sum")
                            if "total_after_gmc_$" in nums and "cum_after_gmc_$" in nums:
                                run_cum_gmc += nums["total_after_gmc_$"]
                                if abs(nums["cum_after_gmc_$"] - run_cum_gmc) > 0.10:
                                    errors.append(f"daily_pnl.csv row {r_idx}: cum_after_gmc_$ inconsistent with running sum")
                    for r_day in sorted(revealed_days | committed_days):
                        if dt.date.fromisoformat(r_day) <= today_local - dt.timedelta(days=2) and r_day not in settled_days:
                            errors.append(
                                f"daily_pnl.csv: missing settled row for day '{r_day}' (op_day <= {today_local - dt.timedelta(days=2)})"
                            )
        except Exception as exc:
            errors.append(f"daily_pnl.csv: failed to parse ({exc})")

    if errors:
        print("FAIL:")
        for e in errors:
            print(" -", e)
        return 1
    print(f"PASS: {len(days)} committed day(s) verified ({revealed} revealed), unbroken chain back to H0.")
    return 0


def main() -> int:
    base = Path(__file__).resolve().parent
    if len(sys.argv) > 1:
        arg = sys.argv[1]
        if arg.lower() == "pjm":
            return verify_ledger_dir(base)
        return verify_ledger_dir((base / arg).resolve())

    # Default (no args): verify all active live sub-ledgers if present
    active = [base / name for name in ("nyiso", "caiso") if (base / name / "prereg.json").is_file()]
    if active:
        rc = 0
        for sub in active:
            print(f"=== Verifying active ledger: {sub.name}/ ===")
            rc = max(rc, verify_ledger_dir(sub))
        if (base / "prereg.json").is_file():
            print(
                "\n[Note] Legacy root prereg.json (PJM, 2026-12-11) was aborted pre-Day-1 due to "
                "GridStatus free-tier API cap (0 trades executed). Run `python3 verify.py pjm` to inspect it explicitly."
            )
        return rc
    return verify_ledger_dir(base)


if __name__ == "__main__":
    sys.exit(main())
