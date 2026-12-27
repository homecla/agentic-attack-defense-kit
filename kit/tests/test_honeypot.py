"""From the decoy to the honeypot to the ban, with real nginx, decoy, snapshot.py and "ban.py watch"."""
import json, os, re, shutil, subprocess, sys, tempfile, time
from pathlib import Path
import test_proxy as t

kit, BASE = t.kit, "10.211.78."
t.NET = "agent-kit-honeypot-test"
t.IP = {"decoy": BASE + "10", "gw": BASE + "11", "app": BASE + "13", "victim": BASE + "21", "attacker": BASE + "22", "other": BASE + "23", "third": BASE + "24"}
IP, ENGINE, run, is_, name, PORT = t.IP, t.ENGINE, t.run, t.is_, t.name, 18101
HOST = "decoy-svc.decoy-ns.svc.cluster.local"


def ask(who, path, method="GET", body=None, headers=()):
    a = [x for h in headers for x in ("-H", h)] + (["--data-binary", body] if body is not None else [])
    raw = run(ENGINE, "exec", name(who), "curl", "-s", "-i", "-X", method, "-H", "Host: app.example.com", *a, f"http://{IP['gw']}{path}").stdout
    head, _, b = raw.replace("\r\n", "\n").partition("\n\n")
    hs = [tuple(l.split(": ", 1)) for l in head.split("\n")[1:] if ": " in l]
    return {"method": method, "path": path, "status": int(head.split()[1]), "headers": hs, "body": b}


def shape(r):
    """What a client can compare: not the date, nor the value of the request id."""
    return r["status"], sorted((k.lower(), "" if k.lower() in ("date", "x-request-id") else v) for k, v in r["headers"]), r["body"]


def main():
    root = Path(tempfile.mkdtemp())
    for f in ("decoys", "elk", "ingress", "rules", "secops", "sentinel", "splunk", "tools", "wazuh"):
        shutil.copytree(kit / f, root / f)
    # A diagnostic page that the application has: from outside, the decoy answers in its place.
    f = root / "decoys/candidates.json"
    cand = json.loads(f.read_text())
    cand["routes"].append({"id": "diag", "path": "/example-diag", "diag": True, "missing": True, "tree": True})
    f.write_text(json.dumps(cand))
    s, c = root / "sites/x", root / "c"
    s.mkdir(parents=True); (c / "bans").mkdir(parents=True); (c / "www/api").mkdir(parents=True)
    www = c / "www"
    page = lambda title, extra="": f'<html><head><link rel="stylesheet" href="/style.css"></head><body><h1>{title}</h1><a href="/about.html">a</a> <a href="/contact.html">c</a>{extra}<script src="/app.js"></script></body></html>'
    for f, x in {"index.html": page("Home"), "about.html": page("About"), "contact.html": page("Contact", " write to info@example.com"), "style.css": "h1{color:red}", "app.js": "console.log(1)",
                 "404.html": "<h1>Nothing here</h1>", "api/customers": '{"customers":["PRIVATE-NAME"]}', "api/products": '{"products":[1,2,3]}', "example-diag": "REAL-ENVIRONMENT"}.items():
        (www / f).write_text(x)
    (c / "app.conf").write_text("""events {}
http { include /etc/nginx/mime.types; access_log /dev/stdout;
  server { listen 80; root /c/www; error_page 404 /404.html; add_header X-Frame-Options DENY always; add_header Content-Security-Policy "default-src 'self'" always; add_header X-Request-Id $request_id always;
    location /api/ { default_type application/json; error_page 404 = @no; } location @no { default_type application/json; return 404 '{"error":"no such path"}'; }
    location = /login { default_type application/json; return 401 '{"error":"wrong user or password"}'; } } }
""")
    (s / "site.toml").write_text(f'''name="x"\nhosts=["app.example.com"]\nbase_url="http://app.example.com"
[proxy]\nclient_from_right = 0\n[honeypot]\nenabled = true\ninclude = ["/api/products"]
[[honeypot.replies]]\nmethod="POST"\npath="/login"\nstatus=401\nbody='{{"error":"wrong user or password"}}'\n''')
    (s / "paths.json").write_text(json.dumps([{"path": q, "kind": "exact", "from": "test"} for q in ("/", "/about.html", "/api/customers", "/api/products", "/login", "/example-diag")]))
    vol = ["-v", f"{c}:/c:ro", "-v", f"{c}/bans:/etc/nginx/bans:ro"]
    watcher = None
    t.clean()
    try:
        run(ENGINE, "network", "create", "--subnet", BASE + "0/24", t.NET)
        t.start("app", [*vol, "-p", f"127.0.0.1:{PORT}:80"], "-c", "/c/app.conf", "-g", "daemon off;")
        time.sleep(1.5)
        tool = lambda n, *a: run(sys.executable, str(root / "tools" / n), str(s), *a)
        res = ["--resolve", f"127.0.0.1:{PORT}"]
        tool("headers.py", *res, "--path", "/", "--path", "/about.html", "--path", "/style.css", "--path", "/app.js")
        tool("snapshot.py", *res, "--delay", "0.02")
        rep = (s / "snapshot/report.md").read_text()
        is_("snapshot: private data is not copied, and is reported", ("/api/customers`: data" in rep, any(b"PRIVATE" in f.read_bytes() for f in (s / "snapshot/files").iterdir())), (True, False))
        is_("snapshot: an address in a page is reported", "`/contact.html` may hold: e-mail address" in rep, True)
        print(tool("build.py").stdout.strip().splitlines()[-2])
        out = s / "out"
        is_("no ban at the cloud WAF for decoys", "rate-based-ban" in [x for x in (out / "waf/cloud-armor.sh").read_text().split("\n\n") if "Decoy path" in x][0], False)

        for f in ("ban-map.conf", "ban-server.conf", "decoy-locations.conf"):
            (c / f).write_text((out / "ingress" / f).read_text().replace(f"http://{HOST};", f"http://{IP['decoy']}:8080;"))
        bans = c / "bans"
        shutil.copy(out / "ingress/proxies.txt", bans); (bans / "allowlist.txt").write_text(""); (bans / "banned.conf").write_text("")
        (c / "gw.conf").write_text("""events {}
http { log_format x '$remote_addr $client_banned $status $request_uri'; access_log /dev/stdout x; include /c/ban-map.conf;
  server { listen 80; include /c/ban-server.conf; include /c/decoy-locations.conf; location / { proxy_pass http://%s; proxy_set_header Host $host; } } }
""" % IP["app"])
        arch = run(ENGINE, "info", "--format", "{{.Host.Arch}}").stdout.strip()
        subprocess.run(["go", "build", "-o", str(c / "decoy"), "."], cwd=out / "decoys", check=True, env={**os.environ, "GOOS": "linux", "GOARCH": arch, "CGO_ENABLED": "0"})
        shutil.copy(out / "decoys/decoys.json", c); shutil.copytree(out / "decoys/pages", c / "pages")
        t.start("decoy", [*vol, "-e", "DECOY_SEED=0123456789abcdef0123456789abcdef"], "-config", "/c/decoys.json", "-pages", "/c/pages", entry="/c/decoy")
        (c / "fake").mkdir()
        (c / "fake/list.conf").write_text(run(ENGINE, "exec", "-e", "DECOY_SEED=0123456789abcdef0123456789abcdef", name("decoy"), "/c/decoy", "-config", "/c/decoys.json", "-secrets").stdout)
        t.start("gw", [*vol, "-v", f"{c}/fake:/etc/nginx/fake-secrets:ro"], "-c", "/c/gw.conf", "-g", "daemon off;")
        for n in ("victim", "attacker", "other", "third"):
            t.start(n, [], "600", entry="sleep")
        time.sleep(1.5)
        logs = subprocess.Popen([ENGINE, "logs", "-f", name("decoy")], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        wlog = open(root / "watch.log", "w")
        watcher = subprocess.Popen([sys.executable, str(out / "ingress/ban.py"), "--dir", str(bans), "watch", "--reload", f"{ENGINE} exec {name('gw')} nginx -c /c/gw.conf -s reload"], stdin=logs.stdout, stdout=wlog, stderr=wlog)

        look = ("/", "/about.html", "/contact.html", "/style.css", "/app.js", "/api/products", "/nope", "/api/nope", "/robots.txt")
        before = {q: ask("attacker", q) for q in look}
        login = ask("attacker", "/login", "POST", '{"u":"a","p":"b"}')
        is_("the real application answers first", (before["/"]["status"], before["/api/products"]["status"]), (200, 200))
        is_("the real diagnostic page is out of reach, though the application has it", ("REAL" in ask("other", "/example-diag")["body"], "`/example-diag` is in test" in (out / "decoys.md").read_text()), (False, True))
        is_("a missing diagnostic page looks like any unknown path", ask("third", "/example-diag/env")["status"], 404)
        t0 = time.time()
        while (bans / "banned.conf").read_text().count(" 2;") < 2 and time.time() - t0 < 20:
            time.sleep(.1)
        is_("both clients are diverted", (bans / "banned.conf").read_text(), f"{IP['other']}/32 2;\n{IP['third']}/32 2;\n")
        run(sys.executable, str(out / "ingress/ban.py"), "--dir", str(bans), "remove", IP["other"]); run(sys.executable, str(out / "ingress/ban.py"), "--dir", str(bans), "remove", IP["third"])
        t0 = time.time()
        env = ask("attacker", "/example-decoy/settings.txt")
        while "2;" not in (bans / "banned.conf").read_text() and time.time() - t0 < 20:
            time.sleep(.1)
        took = time.time() - t0
        while "PRIVATE" in run(ENGINE, "exec", name("attacker"), "curl", "-s", "-H", "Host: app.example.com", f"http://{IP['gw']}/api/customers").stdout and time.time() - t0 < 20:
            time.sleep(.2)                 # on a Mac the container can see the new file late: the reload is then tried again
        is_("diverted after one touch", (bans / "banned.conf").read_text(), f"{IP['attacker']}/32 2;\n")
        print(f"     in {took:.1f} s")
        reals = lambda: sum(l.startswith(IP["gw"]) for l in run(ENGINE, "logs", name("app")).stdout.splitlines())
        n = reals()
        for q in look:
            a = ask("attacker", q)
            is_(f"same answer as before, {q}", shape(a), shape(before[q]))
        is_("same answer as before, login", shape(ask("attacker", "/login", "POST", '{"u":"a","p":"REALPASSWORD"}', ["Cookie: s=REALCOOKIE"])), shape(login))
        is_("same decoy as before", shape(ask("attacker", "/example-decoy/settings.txt")), shape(env))
        is_("private data is out of reach", ask("attacker", "/api/customers")["status"], 404)
        is_("nothing of this reached the application", reals() - n, 0)

        secret = re.search(r"DB_PASSWORD=(\w+)", env["body"])[1]
        docs = json.loads(ask("attacker", "/example-console/openapi.json")["body"])
        is_("a wrong secret is refused", ask("attacker", "/example-console/session", "POST", '{"login":"x","secret":"WRONGSECRET"}')["status"], 401)
        ses = json.loads(ask("attacker", "/example-console/session", "POST", json.dumps({"login": "app_rw", "secret": secret}))["body"])
        auth, todo, done = [f"Authorization: Bearer {ses['session']}"], [ses["next"]], []
        while todo:                          # follow every path that the answers name
            q = todo.pop()
            if q in done or q.endswith("/session"):
                continue
            done.append(q)
            r = ask("attacker", q, headers=auth)
            is_(f"step {q}", r["status"], 200)
            todo += re.findall(r'"(/example-console/[^"]+)"', r["body"])
        is_("the fake pages lead through at least four steps", len(done) >= 4, True)
        is_("every path of the fake documentation exists", [q for q in docs["paths"] if "{" not in q and q != "/session" and docs["servers"][0]["url"] + q not in done], [])
        ask("attacker", "/example-decoy/nothing")
        stolen = json.loads(ask("attacker", "/example-decoy/users.json")["body"])["users"][0]["api_token"]
        is_("any fake token opens the fake pages", ask("attacker", "/example-console/items", headers=[f"Authorization: Bearer {stolen}"])["status"], 200)

        ev = [json.loads(l) for l in run(ENGINE, "logs", name("decoy")).stdout.splitlines() if l.startswith("{")]
        is_("the use of the fake secret is in the log", "settings/db" in {e.get("honeytoken") for e in ev}, True)
        is_("so is the one of the users list", "users-list/a" in {e.get("honeytoken") for e in ev}, True)
        everything = json.dumps(ev) + run(ENGINE, "logs", name("gw")).stdout
        is_("no password, cookie or secret in the logs", [x for x in ("REALPASSWORD", "REALCOOKIE", "WRONGSECRET", secret, ses["session"]) if x in everything], [])
        is_("cookies stop at nginx", any(e["has_cookie"] for e in ev), False)
        n = reals()
        import base64
        basic = "Authorization: Basic " + base64.b64encode(f"app_rw:{secret}".encode()).decode()
        is_("a fake secret from a new address: the application never sees it, not even once", (ask("victim", "/api/customers", headers=[basic])["status"], reals() - n), (404, 0))
        t0 = time.time()
        while IP["victim"] not in (bans / "banned.conf").read_text() and time.time() - t0 < 20:
            time.sleep(.1)
        is_("and that address is diverted", f"{IP['victim']}/32 2;" in (bans / "banned.conf").read_text(), True)
        run(sys.executable, str(out / "ingress/ban.py"), "--dir", str(bans), "remove", IP["victim"])
        t0 = time.time()
        while run(ENGINE, "exec", name("gw"), "nginx", "-c", "/c/gw.conf", "-s", "reload", check=False) and ask("victim", "/api/customers", headers=["Authorization: Bearer 0123456789abcdef0123456789abcdef"])["status"] != 200 and time.time() - t0 < 20:
            time.sleep(1)
        n = reals()
        is_("the ordinary client is still in the real application", (ask("victim", "/api/customers")["body"], reals() - n), ('{"customers":["PRIVATE-NAME"]}', 1))

        watcher.terminate(); watcher.wait()
        st = json.loads((bans / "bans.json").read_text())
        st[IP["attacker"] + "/32"]["until"] = time.time() - 1
        (bans / "bans.json").write_text(json.dumps(st))
        run(sys.executable, str(out / "ingress/ban.py"), "--dir", str(bans), "render")
        t0 = time.time()             # a folder shared with a Mac shows a replaced file only after a moment
        while True:
            run(ENGINE, "exec", name("gw"), "nginx", "-c", "/c/gw.conf", "-s", "reload", check=False); time.sleep(1)
            r = ask("attacker", "/")
            if r["status"] == 429 or time.time() - t0 > 20:
                break
        is_("when the time is over, the ban", (r["status"], dict((k.lower(), v) for k, v in r["headers"]).get("retry-after")), (429, "43200"))
        print((root / "watch.log").read_text().strip())
    finally:
        if watcher:
            watcher.kill(); logs.kill()
        t.clean()
    print("all ok" if not t.failed else f"{t.failed} FAILED")
    return bool(t.failed)


if __name__ == "__main__":
    sys.exit(main())
