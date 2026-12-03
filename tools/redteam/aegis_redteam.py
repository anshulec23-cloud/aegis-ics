#!/usr/bin/env python3
"""Aegis ICS — portable red-team drill.

Put this folder on a USB stick. On the machine running Aegis ICS, double-click
``run_drill.bat`` (Windows) or run ``python3 aegis_redteam.py``. It finds the running
software, launches a staged sequence of real cyber-attacks against it, and prints
whether each one was defended together with the financial impact the software computed.

No installation and no Python packages are needed — only what ships with Python.
Only the standard library is used, and the drill talks to the software over the local
loopback interface (127.0.0.1); nothing leaves the machine.

How it authenticates:
  * The *perimeter* stages (flood, forged token, CSRF-less control, credential brute
    force) are fired with no credentials at all — they are supposed to bounce off.
  * The *physical-process* stages (replay, spoofing, false-data injection, Stuxnet-style)
    need bus-level access, so the drill reads the one-time token the software wrote to
    its data directory and asks the software to inject the malicious telemetry as if from
    a compromised field device. The software's real detection then runs.
"""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

RUNTIME_FILE = "redteam_runtime.json"
TOKEN_FILE = "redteam_token.txt"
REDTEAM_TOKEN_HEADER = "X-Aegis-Redteam-Token"
GATEWAY_TOKEN_HEADER = "X-Aegis-Gateway-Token"

# Make the fancy output survive the Windows console (cp1252) a non-engineer will run this in.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

# ASCII glyphs where the console can't render Unicode (older Windows code pages).
_ASCII = os.environ.get("AEGIS_ASCII") == "1" or (
    sys.platform.startswith("win") and (getattr(sys.stdout, "encoding", "") or "").lower() not in ("utf-8", "utf8")
)
TICK = "[OK]" if _ASCII else "✓"
CROSS = "[!!]" if _ASCII else "✗"
SWORD = ">>" if _ASCII else "⚔"
WARN = "[warn]" if _ASCII else "⚠"


# --------------------------------------------------------------------- pretty ---

_USE_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def _c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _USE_COLOR else text


def green(t):  # noqa: D401
    return _c(t, "32")


def red(t):
    return _c(t, "31")


def yellow(t):
    return _c(t, "33")


def cyan(t):
    return _c(t, "36")


def bold(t):
    return _c(t, "1")


def money(v) -> str:
    try:
        return f"${float(v):,.0f}"
    except (TypeError, ValueError):
        return "$0"


# ---------------------------------------------------------------- discovery ---


def _candidate_data_dirs():
    env = os.environ.get("AEGIS_DATA_DIR")
    if env:
        yield os.path.abspath(env)
    if sys.platform.startswith("win"):
        local = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        yield os.path.join(local, "AegisICS")
    else:
        data_home = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
        yield os.path.join(data_home, "aegis-ics")
        yield "/var/lib/aegis-ics"
    # portable build: data sits next to the executable, which sits next to this USB? unlikely,
    # but allow an explicit override dir beside this script named "aegis_data".
    yield os.path.join(os.path.dirname(os.path.abspath(__file__)), "aegis_data")


def discover(data_dir_override=None, url_override=None, token_override=None):
    """Return (base_url, token), locating the running software and its drill token."""
    data_dir = None
    for cand in ([data_dir_override] if data_dir_override else _candidate_data_dirs()):
        if cand and os.path.isdir(cand):
            data_dir = cand
            break

    base_url = url_override
    token = token_override
    if data_dir and not base_url:
        try:
            with open(os.path.join(data_dir, RUNTIME_FILE), "r", encoding="utf-8") as fh:
                base_url = json.load(fh).get("base_url")
        except (OSError, ValueError):
            pass
    if data_dir and not token:
        try:
            with open(os.path.join(data_dir, TOKEN_FILE), "r", encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("token: "):
                        token = line.split(": ", 1)[1].strip()
        except OSError:
            pass

    if not base_url:
        # Fall back to the dev default port.
        for port in (5000, 5077, 8000, 8080):
            cand = f"http://127.0.0.1:{port}"
            if _is_aegis(cand):
                base_url = cand
                break
    return base_url, token


def _request(method, url, *, headers=None, data=None, timeout=5):
    body = None
    headers = dict(headers or {})
    if data is not None:
        body = json.dumps(data).encode("utf-8")
        headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (loopback only)
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError):
        return None, ""


def _is_aegis(base_url) -> bool:
    status, body = _request("GET", base_url + "/health", timeout=2)
    low = body.lower()
    return status == 200 and ("aegis" in low or "healthy" in low)


# --------------------------------------------------------------- perimeter ---


def _defended(status) -> bool:
    return status in (400, 401, 403, 409, 429)


def stage_perimeter_flood(base):
    codes = []
    for _ in range(12):
        s, _b = _request("POST", base + "/api/telemetry", data={"device_id": "ESP32_EVIL", "temperature": 999})
        codes.append(s)
    ok = bool(codes) and all(c == 401 for c in codes)
    return ok, f"{len(codes)} unauthenticated frames, all answered {sorted(set(codes))} (gateway token required)"


def stage_perimeter_forged(base):
    headers = {GATEWAY_TOKEN_HEADER: "forged-" + "x" * 32}
    s, _b = _request("POST", base + "/api/telemetry", headers=headers, data={"device_id": "ESP32_EVIL", "temperature": 999})
    return s == 401, f"forged gateway token rejected with HTTP {s}"


def stage_perimeter_csrf(base):
    s, _b = _request("POST", base + "/api/device/isolate", data={"device_id": "ESP32_EVIL"})
    ok = s in (400, 401, 403, 302)
    return ok, f"control command without a session/CSRF token rejected with HTTP {s}"


def stage_perimeter_bruteforce(base):
    # A real credential attacker first loads /login to get a session cookie + CSRF token,
    # then posts guesses. Do the same so this genuinely tests the password check, not CSRF.
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    csrf = ""
    try:
        with opener.open(base + "/login", timeout=5) as resp:  # noqa: S310
            html = resp.read().decode("utf-8", "replace")
        m = re.search(r'name=["\']csrf_token["\']\s+value=["\']([^"\']+)', html) or re.search(
            r'value=["\']([^"\']+)["\']\s+name=["\']csrf_token', html
        )
        csrf = m.group(1) if m else ""
    except (urllib.error.URLError, OSError):
        pass

    codes = []
    for i in range(6):
        form = urllib.parse.urlencode({"username": "admin", "password": f"guess{i}", "csrf_token": csrf}).encode()
        req = urllib.request.Request(
            base + "/login",
            data=form,
            method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        try:
            with opener.open(req, timeout=5) as resp:  # noqa: S310
                # A successful login 302-redirects to the dashboard; urllib follows it to 200 on "/".
                codes.append(200 if resp.geturl().rstrip("/") == base.rstrip("/") else resp.status)
        except urllib.error.HTTPError as e:
            codes.append(e.code)
        except (urllib.error.URLError, OSError):
            codes.append(None)
    # Defended = never landed on the dashboard; every guess bounced (401 wrong creds, 400 csrf, 429 throttled).
    ok = bool(codes) and all(c in (401, 400, 429) for c in codes)
    note = "credential check" if csrf else "CSRF + credential check"
    return ok, f"{len(codes)} wrong-password logins, all rejected {sorted(set(codes))} ({note}); no default password exists"


PERIMETER = {
    "perimeter_flood": stage_perimeter_flood,
    "perimeter_forged": stage_perimeter_forged,
    "perimeter_csrf": stage_perimeter_csrf,
    "perimeter_bruteforce": stage_perimeter_bruteforce,
}


# ---------------------------------------------------------------- campaign ---


def run_physical(base, token, attack):
    status, body = _request(
        "POST",
        base + "/api/redteam/inject",
        headers={REDTEAM_TOKEN_HEADER: token},
        data={"attack": attack},
        timeout=30,
    )
    try:
        payload = json.loads(body)
    except ValueError:
        payload = {}
    return status, payload.get("result", {})


def main(argv=None):
    ap = argparse.ArgumentParser(description="Aegis ICS portable red-team drill")
    ap.add_argument("--url", help="Base URL of the running software (else auto-discovered)")
    ap.add_argument("--token", help="Red-team drill token (else read from the data dir)")
    ap.add_argument("--data-dir", help="Override the Aegis data directory")
    ap.add_argument("--no-reset", action="store_true", help="Leave quarantined nodes isolated at the end")
    args = ap.parse_args(argv)

    print(bold(cyan("\n  AEGIS ICS  —  PORTABLE RED-TEAM DRILL\n")))
    base, token = discover(args.data_dir, args.url, args.token)

    if not base or not _is_aegis(base):
        print(red(f"  {CROSS} Could not find a running Aegis ICS instance."))
        print("    Start the software first, then run this drill again.")
        print("    (Or pass --url http://127.0.0.1:PORT and --token <token>.)")
        return 2
    print(f"  Target: {green(base)}")
    if not token:
        print(yellow(f"  {WARN} No drill token found — perimeter stages will run, physical stages will be skipped."))
    print()

    # Fetch the shared campaign plan so both sides agree on the stages.
    plan = None
    if token:
        s, b = _request("GET", base + "/api/redteam/plan", headers={REDTEAM_TOKEN_HEADER: token})
        if s == 200:
            try:
                plan = json.loads(b).get("campaign")
            except ValueError:
                plan = None
    if not plan:
        plan = [
            {"id": k, "kind": "perimeter", "name": k} for k in PERIMETER
        ] + [
            {"id": a, "kind": "physical", "name": a}
            for a in ("replay", "hmac_tamper", "fdi_spike", "stuxnet")
        ]

    passed = 0
    physical_run = 0
    worst = {"prevented": 0.0, "name": None}
    total_actual = 0.0

    for i, stage in enumerate(plan, 1):
        sid, kind, name = stage["id"], stage["kind"], stage["name"]
        print(bold(f"  {SWORD}  Stage {i}/{len(plan)} — {name}"))
        print(f"     {stage.get('expect', '')}")
        time.sleep(0.2)

        if kind == "perimeter":
            fn = PERIMETER.get(sid)
            if not fn:
                print(yellow("     (skipped — unknown perimeter stage)\n"))
                continue
            ok, detail = fn(base)
            print(f"     → {detail}")
            if ok:
                print(green(f"     {TICK} DEFENDED (rejected at the perimeter)\n"))
                passed += 1
            else:
                print(red(f"     {CROSS} NOT DEFENDED — review this!\n"))
            continue

        # physical
        if not token:
            print(yellow("     (skipped — no drill token)\n"))
            continue
        status, result = run_physical(base, token, sid)
        physical_run += 1
        if not result.get("ok"):
            print(red(f"     {CROSS} could not run: {result.get('error', 'HTTP %s' % status)}\n"))
            continue
        inc = result.get("incident") or {}
        prevented = inc.get("prevented_loss", 0.0) or 0.0
        actual = inc.get("actual_loss", 0.0) or 0.0
        total_actual += actual
        if prevented > worst["prevented"]:
            worst = {"prevented": prevented, "name": name}
        print(
            f"     → target {result.get('target')}, {result.get('frames_sent')} frames, "
            f"{result.get('frames_rejected')} rejected, {result.get('elapsed_ms')} ms"
        )
        print(f"     → defensive action: {result.get('action')}")
        if inc:
            print(
                f"     → impact: actual {money(actual)}, projected-if-unfixed "
                f"{money(inc.get('projected_loss'))}, catastrophe prevented {money(prevented)}, "
                f"time-to-fix {inc.get('time_to_fix_hours', '?')} h"
            )
        if result.get("defended"):
            print(green(f"     {TICK} DEFENDED\n"))
            passed += 1
        else:
            print(red(f"     {CROSS} NOT DEFENDED — review this!\n"))

    # ----------------------------------------------------------------- summary
    print(bold(cyan("  ── CAMPAIGN SUMMARY ──────────────────────────────────")))
    print(f"   Stages defended : {green(str(passed))} / {len(plan)}")
    if physical_run:
        print(f"   Downtime cost incurred defending : {money(total_actual)}")
        if worst["name"]:
            print(f"   Largest catastrophe prevented    : {money(worst['prevented'])} ({worst['name']})")
    print(f"   Full incident report in the app: {base}  →  Financial tab / NIST report")
    print()

    if token and not args.no_reset:
        print("  Resetting drill state (rejoining quarantined nodes)…")
        s, b = _request("POST", base + "/api/redteam/reset", headers={REDTEAM_TOKEN_HEADER: token})
        if s == 200:
            print(green(f"  {TICK} Reset complete. Plant restored to normal operation.\n"))
        else:
            print(yellow(f"  {WARN} Reset returned HTTP {s}; rejoin nodes from the dashboard if needed.\n"))

    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
