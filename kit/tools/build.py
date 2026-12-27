#!/usr/bin/env python3
"""Make all the files for one site, in sites/NAME/out/.   build.py sites/NAME [--enforce]

Decoys on paths in use (or that may be in use) are left out. It needs paths.json or observed.json, and headers.json.
"""
import argparse, json, re, shutil, subprocess, sys
from pathlib import Path
from site_ import Site, check

DEFAULTS = {"enumeration_burst": 100, "slow_enumeration": 400, "path_spread": 1000}     # examples: learn yours with tools/baseline.py
SEQUENTIAL = 200            # numbered records that one client reads in a quarter of an hour
SCRIPTS = ["jsp", "jspx", "asp", "aspx", "ashx", "asmx", "php", "phtml", "cfm"]
AI = ["api.anthropic.com", "api.openai.com", "api.deepseek.com", "open.bigmodel.cn", "api.x.ai", "xcai.pro"]     # the FBI list, and OpenAI

p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
p.add_argument("site"); p.add_argument("--enforce", action="store_true")
a = p.parse_args()
site = Site(a.site)
kit, out = site.dir.parents[1], site.dir / "out"
from_right, trusted, behind_nginx = site.proxy()
honeypot, snap = site.get("honeypot", "enabled", False), site.dir / "snapshot"
if honeypot and not behind_nginx:
    sys.exit("[honeypot] needs nginx in front of the decoys: it is nginx that moves a client there")
if honeypot and not (snap / "pages.json").exists():
    sys.exit("[honeypot] needs a copy of the public pages: run tools/snapshot.py first")
used = (site.load("paths.json") or []) + (site.load("observed.json") or [])
headers = site.load("headers.json")
if not used:
    sys.exit("no list of the paths in use: run tools/paths.py or tools/baseline.py first")
if not headers or set(site.cfg["hosts"]) - set(headers):
    sys.exit("no headers for " + ", ".join(set(site.cfg["hosts"]) - set(headers or {})) + ": run tools/headers.py first")

# Decoy accounts: names that nobody has. The regex finds them in a form or in JSON, in a field that holds a user.
accounts = site.get("decoy_accounts", "names", [])
for n in accounts:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{4,62}[A-Za-z0-9]", n):
        sys.exit(f"[decoy_accounts] {n!r}: 6 to 64 letters, digits, dots, - and _, without the domain")
    if n.lower() in ("administrator", "webmaster", "postmaster", "support", "service", "backup", "sysadmin", "supervisor", "operator"):
        sys.exit(f"[decoy_accounts] {n!r} is a name that anybody can try: choose one that nobody would guess")
names = "|".join(re.escape(n).replace(r"\-", "-") for n in accounts)
field = r"[a-z0-9_.\[\]-]{0,30}(?:user|login|mail|name|account|uid)[a-z0-9_.\[\]-]{0,30}"
account_rx = rf"(?:^|[&,{{\s])\x22?{field}\x22?\s*[=:]\s*\x22?(?:{names})(?:(?:@|%40)[a-z0-9.-]+)?(?:[\x22&,}}\s]|$)"

# Decoys
cfg = json.loads((kit / "decoys/candidates.json").read_text())
warn_diag = []
routes, lines = [], ["| Decoy | Use | Why |", "|---|---|---|"]
for r in cfg["routes"]:
    state, why = check(r["path"], used)
    if r.get("diag"):
        # Nobody outside needs these pages, so being in the code is no reason to leave them open. Only real visits are.
        if not honeypot:
            state, why = "WAF rule 1000110 closes it", None
        elif state != "free" and not why["from"].startswith("logs"):
            warn_diag.append(f"`{r['path']}` is in {why['from']}: from outside, the decoy answers now. Inside nothing changes. If a system reads it through the public address, add `{r['id']}` to exclude.")
            state, why = "free", None
    if r["id"] in site.get("decoys", "exclude", []):
        state, why = "excluded", {"path": "site.toml", "from": "exclude"}
    r["state"] = state
    lines.append(f"| {r['path']} | {'yes' if state == 'free' else 'no, ' + state} | {why['path'] + ' in ' + why['from'] if why else ''} |")
    if state == "free":
        routes.append(r)
# A tree takes every path below it: one path in use there, and none of it can be a decoy.
trees = {r["path"] for r in cfg["routes"] if r.get("tree")}
root = lambda path: next((t for t in trees if path == t or path.startswith(t + "/")), None)
lost = {root(r["path"]) for r in cfg["routes"] if r["state"] != "free"} - {None}
lines += [""] + warn_diag
if lost - {t for t in trees if not honeypot and any(r["path"] == t and r.get("diag") for r in cfg["routes"])}:
    lines.append(f"\nNothing below {', '.join(sorted(lost))} is used as a decoy: some path there is not free.")
routes = [r for r in routes if root(r["path"]) not in lost]
for r in cfg["routes"]:
    del r["state"]
if len(routes) < 3:
    sys.exit("fewer than 3 free decoys: add candidates to decoys/candidates.json")
first = headers[site.cfg["hosts"][0]]
profile = lambda h: {"headers": h["headers"], "random_headers": h["random_headers"]}
for r in routes:
    if r.get("content_type") == "application/json":
        r["content_type"] = first["json_content_type"]
types = {h["json_content_type"] for h in headers.values()}
if len(types) > 1:
    print("the hosts send different JSON content types: the decoys use the one of", site.cfg["hosts"][0])
# The decoy accounts of this site, in the decoys that show users ("accounts" in candidates.json): all in the "lines" one, three in the "json" one.
new = [n for n in accounts if not any(f'"{n}"' in r.get("body", "") or f"{n}:" in r.get("body", "") for r in routes)]
shown = False
for r in routes:
    kind = r.pop("accounts", None)
    shown = shown or bool(kind)
    if kind == "lines":
        r["body"] += "".join(f"{n}:{{{{token:account{i}}}}}\n" for i, n in enumerate(new))
    if kind == "json" and new:
        users = json.loads(r["body"])
        users["users"] += [{"id": 10 + i, "login": n, "api_token": f"{{{{token:account{i}}}}}"} for i, n in enumerate(new[:3])]
        r["body"] = json.dumps(users)
if new and not shown:
    print("WARNING: no decoy shows the names of [decoy_accounts]: put them where an intruder looks, or nobody will ever find them")
cfg.update(xff_from_right=from_right + behind_nginx, routes=routes,
           profiles={"default": {"hosts": [], **profile(first)}, **{h: {"hosts": [h], **profile(headers[h])} for h in site.cfg["hosts"]}})
if out.exists():
    shutil.rmtree(out)          # generated only
(out / "decoys").mkdir(parents=True)
for f in ("main.go", "go.mod", "Dockerfile", "kustomization.yaml", "k8s", "pages"):
    (shutil.copytree if (kit / "decoys" / f).is_dir() else shutil.copy)(kit / "decoys" / f, out / "decoys" / f)
(out / "decoys/decoys.json").write_text(json.dumps(cfg, indent=2) + "\n")
(out / "decoys.md").write_text("\n".join(lines) + "\n")
if honeypot:
    data = json.loads((snap / "pages.json").read_text())
    if set(site.cfg["hosts"]) - set(data):
        sys.exit("no copied pages for " + ", ".join(set(site.cfg["hosts"]) - set(data)) + ": run tools/snapshot.py")
    decoy_paths = {r["path"] for r in routes}
    for h in data.values():
        h["pages"] = {q: v for q, v in h["pages"].items() if (q.rstrip("/") or "/") not in decoy_paths}
        h["replies"] = [{"content_type": "application/json", "status": 200, **{k: v for k, v in r.items() if k != "body_file"}, **({"body": (site.dir / r["body_file"]).read_text()} if "body_file" in r else {})}
                        for r in site.get("honeypot", "replies", [])]
    shutil.copytree(snap / "files", out / "decoys/pages", dirs_exist_ok=True)
    (out / "decoys/pages/pages.json").write_text(json.dumps({"": data[site.cfg["hosts"][0]], **data}, indent=1) + "\n")
f = out / "decoys/k8s/decoys.yaml"
f.write_text(f.read_text().replace('decoys.json"]   # @HONEYPOT@', 'decoys.json", "-pages", "/pages"]' if honeypot else 'decoys.json"]'))
rx = "^/(?:" + "|".join(re.escape(r["path"][1:]).replace(r"\-", "-") + ("(?:/.*)?" if r.get("tree") else "") for r in routes if r.get("tree") or not root(r["path"])) + ")/?$"

# Thresholds: override, then a reliable baseline, else the higher of baseline and default.
base = site.load("baseline.json")
th = {}
for k, d in DEFAULTS.items():
    b = base["metrics"][k]["threshold"] if base else None
    th[k] = site.get("detection", "override", {}).get(k) or (b if base and base["reliable"] else max(d, b or 0))
for k in site.get("detection", "override", {}):
    if k not in (*DEFAULTS, "sequential_records"):
        sys.exit(f"[detection.override] {k} is unknown")
th["sequential_records"] = site.get("detection", "override", {}).get("sequential_records", SEQUENTIAL)
missing = sorted({s for h in headers.values() for s in h["missing_status"] if s >= 400} | {404})

# WAF: common rules, plus the decoys of this site
# A ban at the cloud WAF would take the client away from the honeypot after a few requests.
rate = site.get("decoys", "ban", "" if honeypot else "5/600;ban=1800")
if honeypot and rate:
    print("WARNING: [decoys] ban makes the cloud WAF ban the clients that the honeypot should keep")
(out / "waf").mkdir()
site_conf = out / "waf/site.conf"
site_conf.write_text(f"""# Generated by tools/build.py for {site.name}.
SecRule REQUEST_FILENAME "@rx (?i){rx}" \\
    "id:1000010,phase:1,pass,log,msg:'Decoy path',tag:'kit/first'{f",tag:'kit/rate={rate}'" if rate else ""}"
""" + (f"""
SecRule REQUEST_BODY "@rx (?i){account_rx}" \\
    "id:1000020,phase:2,pass,log,msg:'Decoy account in a login'"
""" if accounts else ""))
# The CRS refuses many paths that make good decoys: the decoy could not answer. On nginx or Apache with ModSecurity this goes before the CRS.
(out / "waf/modsecurity-before-crs.conf").write_text(f"""# Generated by tools/build.py for {site.name}. ModSecurity only: load it BEFORE the CRS. The decoys answer, the WAF stays on for the rest.
SecRule REQUEST_FILENAME "@rx (?i){rx}" \\
    "id:1000011,phase:1,pass,nolog,ctl:ruleEngine=Off"
""")
common = (kit / "rules/common.conf").read_text()
closed = [r for r in routes if r.get("diag")]
if closed:                      # the WAF would refuse the request before the decoy could answer
    common, n = re.subn(r'SecRule REQUEST_FILENAME "@rx [^\n]*\\\n +"id:1000110,[^\n]*\n', "# 1000110 is left out: these paths are decoys here.\n", common)
    assert n == 1, "rule 1000110 not found in rules/common.conf"
(out / "waf/common.conf").write_text(common)
code = subprocess.run([sys.executable, str(kit / "tools/convert.py"), str(site_conf), str(out / "waf/common.conf"), "--out", str(out / "waf"), "--partial"]
                      + (["--enforce"] if a.enforce else [])).returncode
if code:
    sys.exit(code)

# nginx, SecOps, Elastic
shutil.copytree(kit / "ingress", out / "ingress", ignore=shutil.ignore_patterns("__pycache__"))
f = out / "ingress/decoy-locations.conf"
f.write_text(re.sub(r"location ~\* \S+ \{", lambda m: f"location ~* {rx} {{", f.read_text()))
if not honeypot:                # without it, 2 is a ban like 1: never an open door
    f = out / "ingress/ban-server.conf"
    f.write_text(re.sub(r"# @HONEYPOT-BEGIN@.*?# @HONEYPOT-END@\n", "", f.read_text(), flags=re.S))
scan = {"mode": "observe", "missing": th["enumeration_burst"], "blocked": 30, "fast": 60, "fast_mode": "observe", **site.cfg.get("scan", {})}
if scan["mode"] not in ("off", "observe", "divert"):
    sys.exit("[scan] mode must be off, observe or divert")
if scan["fast_mode"] not in ("off", "observe", "divert"):
    sys.exit("[scan] fast_mode must be off, observe or divert")
fast_on = scan["fast"] > 0 and "off" not in (scan["mode"], scan["fast_mode"])
f = out / "ingress/scan-log.conf"
f.write_text(f.read_text().replace("@SCAN_SERVER@", scan.get("server", f"ban-controller.{site.get('ban', 'namespace', 'ingress-nginx')}.svc.cluster.local:5514")))
f = out / "ingress/ban-map.conf"
f.write_text(f.read_text().replace("@MISSING@", "|".join(map(str, missing))).replace("# @ACCOUNTS@", f'"~*{account_rx}" 1;' if accounts else "# none")
             .replace("# @REALIP@", "\n".join([f"set_real_ip_from {t};" for t in trusted] + ["real_ip_header X-Forwarded-For;", "real_ip_recursive on;"])
                                   if from_right else "# The clients connect directly: X-Forwarded-For is not read."))
if not fast_on:                 # no packet for each page, when nobody counts them
    f.write_text(re.sub(r"\n[^\n]*# @FAST@", "", f.read_text()))
f.write_text(re.sub(r" +# @FAST@", "", f.read_text()))
(out / "ingress/proxies.txt").write_text("# Generated by tools/build.py from [proxy] of site.toml. ban.py never bans these.\n" + "".join(f"{t}\n" for t in trusted))
(out / "ingress/allowlist.txt").write_text("# Generated by tools/build.py from never of [ban] and exclude_ips of [detection]. ban.py never bans these.\n"
                                          + "".join(f"{i}\n" for i in dict.fromkeys(site.get("ban", "never", []) + site.get("detection", "exclude_ips", []))))
values = {"NAMESPACE": site.get("ban", "namespace", "ingress-nginx"), "DEPLOYMENT": site.get("ban", "deployment", "REPLACE_DEPLOYMENT"),
          "SERVICE_ACCOUNT": site.get("ban", "service_account", "default"), "CONTAINER": site.get("ban", "container", "nginx"), "UID": site.get("ban", "nginx_uid", 101),
          "HOURS": site.get("honeypot", "hours", 1) if honeypot else 0, "THEN_BAN": site.get("ban", "hours", 12),
          "SCAN": scan["mode"], "SCAN_MISSING": scan["missing"], "SCAN_BLOCKED": scan["blocked"], "SCAN_FAST": scan["fast"], "SCAN_FAST_MODE": scan["fast_mode"]}
for f in (out / "ingress/kustomization.yaml", *(out / "ingress/k8s").iterdir()):
    f.write_text(re.sub(r"@([A-Z_]+)@", lambda m: str(values[m[1]]), f.read_text()))
shutil.copytree(kit / "secops", out / "secops")
# Script files that this site does not have. Those that it has are suspicious only where files are uploaded or stored.
own = [e for e in SCRIPTS if any(re.search(rf"\.{e}\b", u["path"], re.I) for u in used)]
foreign = [e for e in SCRIPTS if e not in own]
stored = r"/(uploads?|media|files?|images?|img|static|assets|tmp|cache)/[^?]*"
script_rx = rf"([^?]*\.({'|'.join(foreign)})" + (rf"|[^?]*{stored}\.({'|'.join(own)})" if own else "") + ")"
ai = site.get("detection", "ai_services", AI)
if not accounts:
    (out / "secops/decoy_account.yaral").unlink()
for f in (out / "secops").glob("*.yaral"):
    t = f.read_text().replace("@DECOYS@", rx[2:-1]).replace("@ACCOUNTS@", names).replace("@SCRIPTS@", script_rx).replace("@AI_SERVICES@", "|".join(map(re.escape, ai))).replace("@MISSING@", " or ".join(f"$e.network.http.response_code = {s}" for s in missing))
    f.write_text(re.sub(r"@(\w+)@", lambda m: str(th[m[1].lower()]), t))
shutil.copytree(kit / "elk", out / "elk", ignore=shutil.ignore_patterns("__pycache__"))
(out / "elk/site.json").write_text(json.dumps({"decoys": [r["path"] for r in routes], "thresholds": th, "missing_status": missing, "decoy_accounts": accounts, "scripts": {"foreign": foreign, "own": own}, "ai_services": ai,
                                               "ai_clients": site.get("detection", "ai_clients", []), "decoys_behind_nginx": behind_nginx,
                                               "exclude_ips": site.get("detection", "exclude_ips", []), "interval": site.get("detection", "interval", "5m")}, indent=1) + "\n")
print(f"{len(routes)} decoys, honeypot {'on' if honeypot else 'off'}, thresholds {th} ({'default' if not base else 'learned' if base['reliable'] else 'baseline not reliable: never under the default'}), unknown paths answer {missing}")
print(out)
