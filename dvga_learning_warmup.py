#!/usr/bin/env python3
"""
dvga_learning_warmup.py
=======================
Push every DVGA inventory API (21 operations on dvga.cropseyit.com) through
the API Security learning period.

Why a separate script from dvga_traffic.py's warmup:
  * Learning is counted PER API, and the platform splits /graphql into one API
    per operation (/graphql#query:users, #mutation:login, ...). The old warmup
    only touched 8 of the 21 operations.
  * DVGA has no Authorization header, so the platform identifies a consumer by
    source IP. Kong (192.168.1.100) is configured with trusted_ips +
    real_ip_header=X-Forwarded-For, so each consumer here gets its own
    X-Forwarded-For IP and is counted as a distinct consumer.

Safety rules baked in:
  * importPaste always targets a fast local URL (DVGA shells out to
    `curl` with NO timeout; the default pastebin.com:443-over-http hangs the
    whole single-threaded app).
  * uploadPaste reuses a small rotating set of filenames (bounded disk use).
  * deletePaste only deletes the paste this consumer just created.
  * deleteAllPastes / readAndBurn are never called.
  * Never send this through Cloudflare (Workers quota). Requests go to Kong by
    IP (--base http://192.168.1.100) with a Host header: dvga.cropseyit.com
    also has Cloudflare AAAA records, and the .98 /etc/hosts pin is IPv4 only.

Usage:
    python3 dvga_learning_warmup.py --consumers 2200 --threads 3
    python3 dvga_learning_warmup.py --consumers 5 --threads 1 -v   # smoke test
    python3 dvga_learning_warmup.py --start 1000 --consumers 1200  # resume
"""

import argparse
import hashlib
import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests

import dvga_common as dv

# Public-looking US residential ranges, so geo stays consistent (one country)
# and nothing lands in RFC1918 / reserved space.
FIRST_OCTETS = [24, 50, 67, 68, 69, 71, 73, 75, 76, 96, 97, 98, 99, 107, 108, 174]

IMPORT_TARGET = {"scheme": "http", "host": "192.168.1.101", "port": 5000, "path": "/"}
UPLOAD_SLOTS = 10
# --normal-only: ops whose only use is exploit-shaped (OS command / SSRF /
# schema introspection) are skipped so the run is pure normal-user traffic.
NORMAL_ONLY_SKIP = {"systemDiagnostics", "systemDebug", "importPaste", "__schema", "__type"}
SKIP_OPS: set = set()
HOST_HEADER = "dvga.cropseyit.com"

_lock = threading.Lock()
_codes = {}


def consumer_ip(idx: int) -> str:
    h = hashlib.sha256(f"dvga-consumer-{idx}".encode()).digest()
    return f"{FIRST_OCTETS[h[0] % len(FIRST_OCTETS)]}.{h[1]}.{h[2]}.{h[3] % 253 + 1}"


def record(op: str, r) -> None:
    if r is None:
        code = "err"
    elif r.status_code // 100 == 2 and not dv.gql_errors(r):
        code = "ok"
    else:
        code = r.status_code if r.status_code // 100 != 2 else "gqlerr"
    with _lock:
        _codes.setdefault(op, {}).setdefault(code, 0)
        _codes[op][code] += 1


def journey(idx: int, base: str, cfg: dict, tout: float, verbose: bool) -> None:
    hdrs = {
        "Host": HOST_HEADER,
        "User-Agent": random.choice(dv.UAS),
        "X-Forwarded-For": consumer_ip(idx),
        "Content-Type": "application/json",
    }

    def q(op, query, variables=None):
        if op in SKIP_OPS:
            return None
        r = dv.graphql(base, query, variables, cfg, hdrs, tout)
        record(op, r)
        if verbose and (r is None or not dv.gql_ok(r)):
            body = "" if r is None else r.text[:160]
            print(f"  [{idx}] {op}: {getattr(r, 'status_code', 'err')} {body}")
        return r

    # 1. GraphiQL page load (inventory entry GET /graphql)
    try:
        r = requests.get(f"{base}/graphql", headers={**hdrs, "Accept": "text/html"}, timeout=tout)
    except requests.RequestException:
        r = None
    record("GET /graphql", r)

    # 2-3. account + login
    username = dv.rand_username("lrn")
    pw = dv.rand_password()
    q("createUser", """mutation($u: String!, $e: String!, $p: String!) {
        createUser(userData: {username: $u, email: $e, password: $p}) { user { id username } } }""",
      {"u": username, "e": dv.rand_email(username), "p": pw})
    tok = dv.login_token(base, username, pw, cfg, hdrs, tout)
    record("login", type("R", (), {"status_code": 200 if tok else 401, "json": lambda s: {}})())

    # 4-6. reads
    q("me", 'query { me(token: "%s") { id username } }' % (tok or ""))
    q("users", "query { users { id username } }")
    q("pastes", "query { pastes(public: true, limit: 10) { id title } }")

    # 7-9, 14. own paste lifecycle
    title = dv.rand_paste_title("lrn")
    r = q("createPaste", """mutation($t: String!, $c: String!) {
        createPaste(title: $t, content: $c, public: true, burn: false) { paste { id title } } }""",
          {"t": title, "c": "learning traffic"})
    pid = (((dv.gql_data(r) or {}).get("createPaste") or {}).get("paste") or {}).get("id")
    if pid is not None:
        q("paste", "query { paste(id: %d) { id title content } }" % int(pid))
        q("editPaste", """mutation($id: Int, $t: String, $c: String) {
            editPaste(id: $id, title: $t, content: $c) { paste { id title } } }""",
          {"id": int(pid), "t": title + " v2", "c": "edited"})

    # 10-11. search + audits
    q("search", 'query { search(keyword: "lrn") { ... on PasteObject { id title } } }')
    # audits returns the whole audit table (+1 row per request -> ~45k rows by
    # the end of a run); @skip keeps the operation without the full-table read.
    q("audits", "query { audits @skip(if: true) { id } }")

    # 12-13. upload (bounded filenames) + import (fast local target only)
    q("uploadPaste", 'mutation { uploadPaste(filename: "lrn-%d.txt", content: "learning traffic") { result } }'
      % (idx % UPLOAD_SLOTS))
    t = IMPORT_TARGET
    q("importPaste", 'mutation { importPaste(scheme: "%s", host: "%s", port: %d, path: "%s") { result } }'
      % (t["scheme"], t["host"], t["port"], t["path"]))

    if pid is not None:
        q("deletePaste", "mutation { deletePaste(id: %d) { result } }" % int(pid))

    # 15-18. system operations (benign arguments)
    q("systemHealth", "query { systemHealth }")
    # systemUpdate's resolver sleeps 20-50 s and DVGA is not monkey-patched
    # (one request blocks the whole server). @skip keeps the operation name in
    # the query text, so the API is still observed, but the resolver never runs.
    q("systemUpdate", "query { systemUpdate @skip(if: true) }")
    q("systemDebug", 'query { systemDebug(arg: "-p 1") }')
    q("systemDiagnostics", 'query { systemDiagnostics(username: "admin", password: "changeme", cmd: "whoami") }')

    # 19-21. introspection operations
    q("__schema", "query { __schema { queryType { name } } }")
    q("__type", 'query { __type(name: "PasteObject") { name } }')
    q("__typename", "query { __typename }")


def main():
    global HOST_HEADER
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=dv.DEFAULT_CONFIG)
    ap.add_argument("--consumers", type=int, default=2200)
    ap.add_argument("--start", type=int, default=0, help="first consumer index (resume)")
    ap.add_argument("--threads", type=int, default=3,
                    help="DVGA serves one request at a time; more threads only queue")
    ap.add_argument("--base", default="http://192.168.1.100",
                    help="Kong proxy by IP (never DNS: dvga.cropseyit.com has Cloudflare AAAA records)")
    ap.add_argument("--host-header", default=HOST_HEADER)
    ap.add_argument("--normal-only", action="store_true",
                    help="skip " + ", ".join(sorted(NORMAL_ONLY_SKIP)))
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()

    if a.normal_only:
        SKIP_OPS.update(NORMAL_ONLY_SKIP)
    HOST_HEADER = a.host_header
    cfg = dv.load_config(a.config)
    base, tout = a.base.rstrip("/"), dv.timeout(cfg)
    if "cropseyit.com" in base and "-mikec." not in base:  # -mikec names are A-only (LAN/WAN :30000)
        raise SystemExit("use the Kong IP for --base; the hostname can resolve to Cloudflare (IPv6)")

    idxs = range(a.start, a.start + a.consumers)
    print(f"[learn] {a.consumers} consumers (idx {a.start}..{idxs[-1]}) x 21 ops -> {base}, threads={a.threads}")
    t0 = time.time()
    done = 0
    with ThreadPoolExecutor(max_workers=a.threads) as ex:
        futs = [ex.submit(journey, i, base, cfg, tout, a.verbose) for i in idxs]
        for f in as_completed(futs):
            f.result()
            done += 1
            if done % 100 == 0 or done == a.consumers:
                el = time.time() - t0
                print(f"  ... {done}/{a.consumers} consumers  {dv.fmt_dur(el)}  "
                      f"(last idx ~{a.start + done - 1})", flush=True)
    print(f"\n[learn] finished in {dv.fmt_dur(time.time() - t0)}")
    for op in sorted(_codes):
        print(f"  {op:18s} {_codes[op]}")


if __name__ == "__main__":
    main()
