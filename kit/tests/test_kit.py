import os, json, re, shutil, subprocess, sys, tempfile, unittest
from pathlib import Path

kit = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(kit / "tools"), str(kit / "tests")]
import baseline, convert, headers, paths, sim
from site_ import Site, check, norm


def conv(text, *extra):
    d = Path(tempfile.mkdtemp())
    (d / "r.conf").write_text(text)
    r = subprocess.run([sys.executable, str(kit / "tools/convert.py"), str(d / "r.conf"), "--out", str(d / "o"), *extra], capture_output=True, text=True)
    return r.returncode, d / "o"


class Convert(unittest.TestCase):
    def test_refused_and_reported(self):
        for var, op, why in (("ARGS", "@rx a(?=b)", "lookaround"), ("ARGS", r"@rx (a)\1", "backreference"), ("ARGS", "@rx a++b", "possessive"),
                             ("ARGS", "@detectSQLi", "operator"), ("TX:score", "@streq 1", "variable"), ("&ARGS", "@streq 0", "variable"),
                             ("REQUEST_FILENAME", "@within /a /b", "operator"), ("ARGS", "@rx (?>a)", "atomic")):
            code, o = conv(f'SecRule {var} "{op}" "id:1,phase:2,deny,msg:\'x\'"\n')
            rep = (o / "report.md").read_text()
            self.assertEqual(code, 1, op)
            self.assertEqual(rep.count("**NO**"), 5, op)
            self.assertIn(why, rep)
            self.assertEqual(json.loads((o / "alibaba/custom_acl.json").read_text()), [])
            self.assertNotIn("rules create", (o / "cloud-armor.sh").read_text())

    def test_azure_limits(self):
        names = [f"decoy-path-number-{i:03}/with-a-long-name" for i in range(60)]
        code, o = conv(f"""SecRule REQUEST_FILENAME "@rx (?i)^/(?:{'|'.join(names)})/?$" "id:1,phase:1,pass,msg:'long'"\n"""
                       + "".join(f"""SecRule REQUEST_HEADERS:X-{i} "@rx a[0-9]+b" "id:{i},phase:1,deny,msg:'r'"\n""" for i in range(2, 9)), "--partial")
        ag, fd = (json.loads((o / f"azure/{n}.json").read_text()) for n in ("application-gateway", "front-door"))
        req = lambda path, query="": dict(path=path, query=query, method="GET", headers={}, body="", ip="1.2.3.4")
        for t in (ag, fd):
            for full in (False, True):
                self.assertTrue(all(sim.azure(t, req("/" + n + s), full) == [1] for n in names for s in ("", "/")))
                self.assertEqual(sim.azure(t, req("/" + names[5], "a=1"), full), [1])
                self.assertEqual(sim.azure(t, req("/x", "u=/" + names[5]), full), [])
                self.assertEqual(sim.azure(t, req("/" + names[5] + "x"), full), [])
        rules = fd["resources"][0]["properties"]["customRules"]["rules"]
        self.assertLessEqual(sum(any(m["operator"] == "RegEx" for m in r["matchConditions"]) for r in rules), 5)
        self.assertIn("a Front Door policy holds 5", (o / "report.md").read_text())
        self.assertEqual({r["action"] for r in rules}, {"Log"})
        self.assertEqual(fd["parameters"]["mode"]["defaultValue"], "Detection")
        _, o = conv("SecRule REQUEST_METHOD \"@streq PUT\" \"id:1,phase:1,deny,msg:'x'\"\n", "--enforce")
        ag = json.loads((o / "azure/application-gateway.json").read_text())
        self.assertEqual((ag["parameters"]["mode"]["defaultValue"], ag["resources"][0]["properties"]["customRules"][0]["action"]), ("Prevention", "Block"))
        self.assertEqual(json.loads((o / "cloudflare/rules.json").read_text())["http_request_firewall_custom"][0]["action"], "block")

    def test_path_regex_on_uri(self):
        for rx, path, want in (("^/a.c$", "/abc", True), ("^/a.c$", "/a/bc", False), ("/x[^/]+$", "/q/xy", True), ("/x[^/]+$", "/q/xy/z", False), ("^/a|b$", None, None), ("a|b", "/zb", True), ("^/a$", "/ab", False)):
            if path is None:
                self.assertRaises(convert.Unsupported, convert.uri_regex, rx); continue
            for host in ("", "https://h.example"):
                for q in ("", "?x=1", "?/abc", "?/q/xy", "?b"):
                    self.assertEqual(bool(re.search(convert.uri_regex(rx), host + path + q)), want, (rx, path, q))
        self.assertIsNone(re.search(convert.uri_regex("^/a.*z$"), "/a?z"))

    def test_finite(self):
        self.assertEqual(convert.finite("(?i)^(?:TR[AU]CE|x?y)$", 9), (["trace", "truce", "y", "xy"], True, True, True))
        self.assertEqual(convert.finite("ab|xaby", 9)[0], ["ab"])
        for rx in ("a+", "a.", "[^a]", "a|", "(?:^|x)a", "[0-9][0-9]"):
            self.assertIsNone(convert.finite(rx, 40), rx)

    def test_cloudflare_apply(self):
        import http.server, threading
        log, theirs = [], {"id": "t1", "description": "their own rule", "expression": "x", "action": "block"}
        state = {"http_request_firewall_custom": [theirs, {"id": "k1", "description": "kit_1 old", "expression": "old", "action": "log", "enabled": True}, {"id": "k9", "description": "kit_9 gone"}]}

        class Api(http.server.BaseHTTPRequestHandler):
            def do(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or "null")
                log.append((self.command, self.path, body, self.headers["Authorization"]))
                phase = self.path.split("/")[-2]
                there = self.command != "GET" or phase in state
                self.send_response(200 if there else 404); self.end_headers()
                self.wfile.write(json.dumps({"result": {"id": "RS", "rules": state.get(phase, [])}}).encode())
            do_GET = do_POST = do_PATCH = do_PUT = do_DELETE = do
            def log_message(self, *a): pass
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Api); threading.Thread(target=srv.serve_forever, daemon=True).start()
        f = Path(tempfile.mkdtemp()) / "rules.json"
        r = lambda i: {"description": f"kit_{i} new", "expression": "e", "action": "log", "enabled": True}
        f.write_text(json.dumps({"http_request_firewall_custom": [r(1), r(2)], "http_ratelimit": [r(3)]}))
        run = lambda *a: subprocess.run([sys.executable, str(kit / "tools/cloudflare_apply.py"), str(f), "Z", *a], capture_output=True, text=True,
                                        env={**os.environ, "CLOUDFLARE_API": f"http://127.0.0.1:{srv.server_port}", "CLOUDFLARE_API_TOKEN": "tok"})
        out = run()
        self.assertEqual({m for m, *_ in log}, {"GET"}, out.stderr)
        self.assertIn("nothing changed", out.stdout); self.assertIn("no longer in the file", out.stdout)
        log.clear(); out = run("--go")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual([(m, p) for m, p, *_ in log if m != "GET"], [("PATCH", "/zones/Z/rulesets/RS/rules/k1"), ("POST", "/zones/Z/rulesets/RS/rules"), ("POST", "/zones/Z/rulesets")])
        self.assertNotIn("tok", out.stdout + out.stderr); self.assertNotIn("their own", out.stdout)
        srv.shutdown()

    def test_preview_unless_enforced(self):
        src = (kit / "rules/common.conf").read_text() + 'SecRule ARGS "@contains x" "id:9,phase:2,pass,log,msg:\'watch\'"\n'
        _, o = conv(src, "--partial")
        self.assertTrue(all("--preview" in c for c in (o / "cloud-armor.sh").read_text().split("\n\n")[1:]))
        self.assertEqual({r["action"] for r in json.loads((o / "alibaba/custom_acl.json").read_text())}, {"monitor"})
        _, o = conv(src, "--partial", "--enforce")
        watch = [c for c in (o / "cloud-armor.sh").read_text().split("\n\n") if "'9 watch'" in c]
        self.assertTrue(watch and all("--preview" in c for c in watch))
        acl = {r["name"]: r["action"] for r in json.loads((o / "alibaba/custom_acl.json").read_text())}
        self.assertEqual((acl["kit_9_1"], acl["kit_1000100"], acl["kit_1000130"]), ("monitor", "block", "block"))

    def test_framework_signatures_only_watch(self):
        """Names are weak: with --enforce too, they never block. A rule that Elastic waits for must exist."""
        src = (kit / "rules/common.conf").read_text()
        _, o = conv(src, "--partial", "--enforce")
        elk = (kit / "elk/install.py").read_text()
        for i in (1000140, 1000141, 1000142, 1000143):
            self.assertRegex(src, rf'"id:{i},phase:1,pass,log,')
            self.assertIn(str(i), elk)
            cmds = [c for c in (o / "cloud-armor.sh").read_text().split("\n\n") if f"'{i} " in c]
            self.assertTrue(cmds and all("--preview" in c for c in cmds), i)
            acl = [r["action"] for r in json.loads((o / "alibaba/custom_acl.json").read_text()) if r["name"].startswith(f"kit_{i}")]
            self.assertEqual(set(acl), {"monitor"}, i)
        self.assertIn('"id:1000144,phase:2,pass,log,', src)
        self.assertIn("1000144", elk)

    def test_tuning(self):
        _, o = conv('#@crs sensitivity=2 sqli xss\nSecRuleRemoveById 942100\nSecRuleUpdateTargetById 941100 "!ARGS:comment"\n', "--partial")
        sh = (o / "cloud-armor.sh").read_text()
        self.assertIn("owasp-crs-v042200-id942100-sqli", sh)
        self.assertIn("--target-rule-ids owasp-crs-v042200-id941100-xss --request-query-param-to-exclude op=EQUALS,val=comment", sh)

    def test_rate(self):
        _, o = conv("SecRule REQUEST_FILENAME \"@rx ^/x$\" \"id:5,phase:1,pass,msg:'r',tag:'kit/rate=7/50;ban=5000'\"\n", "--partial")
        self.assertIn("--ban-duration-sec 3600 --rate-limit-threshold-count 7 --rate-limit-threshold-interval-sec 60", (o / "cloud-armor.sh").read_text())
        self.assertIn("ban of 5000s becomes 3600s", (o / "report.md").read_text())
        self.assertEqual(json.loads((o / "alibaba/custom_acl.json").read_text())[0]["ratelimit"], {"target": "remote_addr", "interval": 50, "threshold": 7, "ttl": 5000})

    @unittest.skipUnless(shutil.which("go"), "go is missing")
    def test_regexes_compile_in_re2(self):
        _, o = conv((kit / "rules/common.conf").read_text() + (kit / "tests/vectors.conf").read_text(), "--partial")
        import shlex
        exprs = " ".join(w for w in shlex.split((o / "cloud-armor.sh").read_text(), comments=True) if ".matches(" in w)
        rx = re.findall(r"matches\(r'([^']*)'\)", exprs)
        self.assertGreater(len(rx), 5)
        (o / "m.go").write_text('package main\nimport ("os";"regexp")\nfunc main(){for _,r:=range os.Args[1:]{regexp.MustCompile(r)}}\n')
        subprocess.run(["go", "run", str(o / "m.go"), *rx], check=True)


class Paths(unittest.TestCase):
    def test_sources(self):
        d = Path(tempfile.mkdtemp()) / "app"
        d.mkdir()
        for name, text in {
            "nginx.conf": "server {\n location = /status { }\n location /img/ { }\n # location /old { }\n location ~ \\.php$ { }\n}",
            "ing.yaml": "kind: Ingress\nspec:\n  rules:\n  - http:\n      paths:\n      - path: /shop\n        pathType: Prefix\n",
            "api.yaml": "openapi: 3.0.0\nservers:\n  - url: https://x.example/v2\npaths:\n  /pets/{id}:\n    get: {}\n",
            "a.js": "app.get('/a/:id', f); router.use(\"/b\", g); fetch('/c/d?x=1')", "b.py": "@app.route('/py/<int:n>')\ndef f(): pass\nurlpatterns=[path('dj/', v)]",
            "C.java": '@RequestMapping("/j")\n@GetMapping(value = "/k")', "d.go": 'mux.HandleFunc("GET /g/{id}", h); r.POST("/gin", h)',
            "e.php": "Route::get('lar/{x}', 1);", "f.cs": '[Route("cs/x")]\napp.MapGet("/min", h);', "skip_test.go": 'mux.HandleFunc("/no", h)',
        }.items():
            (d / name).write_text(text)
        (d / "app/settings").mkdir(parents=True); (d / "app/settings/page.tsx").write_text("x")
        found = {}
        paths.scan(d, found, __import__("collections").Counter())
        got = set(found)
        for want in (("/status", "exact"), ("/img", "prefix"), (r"\.php$", "regex"), ("/shop", "prefix"), ("/v2/pets/{}", "exact"), ("/a/{}", "route"), ("/b", "route"),
                     ("/c/d", "exact"), ("/py/{}", "route"), ("/dj", "route"), ("/j", "route"), ("/k", "route"), ("/g/{}", "route"), ("/gin", "route"),
                     ("/lar/{}", "route"), ("/cs/x", "route"), ("/min", "route"), ("/settings", "exact")):
            self.assertIn(want, got)
        self.assertFalse({p for p, _ in got} & {"/no", "/old"})

    def test_django_includes(self):
        d = Path(tempfile.mkdtemp()) / "proj"
        for f, x in {"site/urls.py": "urlpatterns = [path('', include('web.urls')), path('learn/', include('learn.urls')), path('api/', include(('api.urls', 'api')))]",
                     "web/urls.py": "urlpatterns = [path('about/', v),\n # path('old/', v)\n]", "learn/urls.py": "urlpatterns = [path('', v), path('<slug:s>/', v)]",
                     "api/urls.py": "urlpatterns = [path('v1/', include('api.v1.urls'))]", "api/v1/urls.py": "urlpatterns = [path('users/', v), re_path(r'^items/(\\d+)/$', v)]"}.items():
            (d / f).parent.mkdir(parents=True, exist_ok=True); (d / f).write_text(x)
        found = {}
        paths.scan(d, found, __import__("collections").Counter())
        self.assertLessEqual({("/about", "route"), ("/learn", "route"), ("/learn/{}", "route"), ("/api/v1/users", "route"), (r"^/api/v1/items/(\d+)/$", "regex")}, set(found))
        self.assertFalse({"/{}", "/old", "/users"} & {p for p, _ in found})

    def test_check(self):
        used = [{"path": "/api/items", "kind": "route"}, {"path": "/users", "kind": "route"}, {"path": "/v1/{}", "kind": "exact"}, {"path": "/", "kind": "prefix"}, {"path": r"\.old", "kind": "regex"}]
        for p, want in (("/API/items/", "used"), ("/api/office/users", "suspect"), ("/v1/keys", "suspect"), ("/files.old/HEAD", "suspect"), ("/example", "free")):
            self.assertEqual(check(p, used)[0], want, p)


class Logs(unittest.TestCase):
    def test_formats(self):
        import io
        same = [
            '9.9.9.9 - - [01/Jan/2030:10:00:00 +0000] "GET /a?t=SECRET HTTP/1.1" 404 12 "-" "UA"\n',
            '{"time":"2030-01-01T10:00:00+00:00","client_ip":"9.9.9.9","host":"h","uri":"/a?t=SECRET","status":404,"user_agent":"UA"}\n',
            '[{"timestamp":"2030-01-01T10:00:00Z","httpRequest":{"remoteIp":"9.9.9.9","requestUrl":"https://h/a?t=SECRET","status":404,"userAgent":"UA"}}]',
            '{"time":"2030-01-01T10:00:00+00:00","real_client_ip":"9.9.9.9","host":"h","request_path":"/a","status":"404","http_user_agent":"UA"}\n',
            '{"_source":{"@timestamp":"2030-01-01T10:00:00Z","event":{"dataset":"gateway"},"source":{"ip":"9.9.9.9"},"host":{"name":"h"},"url":{"original":"/a?t=1"},"http":{"response":{"status_code":404}}}}\n']
        for s in same:
            bad = []
            (r,) = baseline.parse(io.StringIO(s), bad)
            self.assertEqual((r[0], r[1], r[3], r[4], bad), ("9.9.9.9", 1893492000.0, "/a", 404, []), s)

    def test_custom_formats(self):
        import io
        d = Path(tempfile.mkdtemp())
        (d / "n.conf").write_text("""http { log_format main '$remote_addr - [$time_local] $host "$request" $status '
            '"$http_user_agent" "$http_x_forwarded_for" $request_time';\n log_format short '$status $uri';
            log_format iso '$time_iso8601|$http_x_forwarded_for|$request_method|$request_uri|$status'; }""")
        (d / "a.conf").write_text('LogFormat "%v:%p %h %l %u %t \\"%r\\" %>s %O \\"%{User-Agent}i\\" \\"%{X-Forwarded-For}i\\"" x\n')
        n, a = baseline.formats_of([d / "n.conf"]), baseline.formats_of([d / "a.conf"])
        self.assertEqual((len(n), len(a)), (2, 1))
        xff = "6.6.6.6, 9.9.9.9, 35.191.0.1"
        for f, l in ((n, f'10.0.0.1 - [01/Jan/2030:10:00:00 +0000] h "GET /a?t=1 HTTP/1.1" 404 "UA \\x22" "{xff}" 0.01\n'),
                     (n, f"2030-01-01T10:00:00+00:00|{xff}|GET|/a?t=1|404\n"),
                     (a, f'h:443 10.0.0.1 - - [01/Jan/2030:10:00:00 +0000] "GET /a?t=1 HTTP/1.1" 404 12 "UA" "{xff}"\n')):
            bad = []
            (r,) = baseline.parse(io.StringIO(l), bad, f, 2)
            self.assertEqual((r[0], r[1], r[3], r[4], bad), ("9.9.9.9", 1893492000.0, "/a", 404, []), l)
        (r,) = baseline.parse(io.StringIO('h.example:443 9.9.9.9 - - [01/Jan/2030:10:00:00 +0000] "GET /a HTTP/1.1" 200 1 "-" "UA"\n'), [])
        self.assertEqual(r[:4], ("9.9.9.9", 1893492000.0, "h.example", "/a"))

    def test_load_balancer_address_and_gz(self):
        import gzip
        root = Path(tempfile.mkdtemp())
        (root / "decoys").mkdir(); shutil.copy(kit / "decoys/candidates.json", root / "decoys")
        s = root / "sites/x"; s.mkdir(parents=True); (root / "logs").mkdir()
        (s / "site.toml").write_text('name="x"\nhosts=["h"]\nbase_url="http://h"\n')
        with gzip.open(root / "logs/access.log.2.gz", "wt") as f:
            f.writelines(f'10.0.0.1 - - [01/Jan/2030:10:00:{i % 60:02} +0000] "GET /p{i} HTTP/1.1" 200 1 "-" "UA"\n' for i in range(200))
        r = subprocess.run([sys.executable, str(kit / "tools/baseline.py"), str(s), str(root / "logs")], capture_output=True, text=True, check=True)
        self.assertIn("load balancer", r.stderr)
        self.assertFalse(json.loads((s / "baseline.json").read_text())["reliable"])

    def test_thresholds(self):
        root = Path(tempfile.mkdtemp())
        (root / "decoys").mkdir(); shutil.copy(kit / "decoys/candidates.json", root / "decoys")
        s = root / "sites/x"; s.mkdir(parents=True)
        (s / "site.toml").write_text('name="x"\nhosts=["h"]\nbase_url="http://h"\n')
        rows = []
        line = lambda t, ip, p, st, ua="M": rows.append(json.dumps({"time": 1766700000 + t, "client_ip": ip, "host": "h", "uri": p, "status": st, "user_agent": ua}))
        for c in range(1200):
            for k in range(1 + c % 30):
                line((c * 601 + k * 9) % (10 * 86400), f"10.0.{c // 250}.{c % 250}", f"/gone/{k}", 404)
            line(c * 700, f"10.0.{c // 250}.{c % 250}", "/home", 200)
        for k in range(500):
            line(5000 + k, "6.6.6.6", f"/x{k}", 404, "sqlmap/1.9")
            line(9000 + k, "7.7.7.7", "/example-decoy/settings.txt" if k == 9 else f"/y{k}", 404)
        (s / "l.json").write_text("\n".join(rows))
        subprocess.run([sys.executable, str(kit / "tools/baseline.py"), str(s), str(s / "l.json")], check=True, capture_output=True)
        b = json.loads((s / "baseline.json").read_text())
        m = b["metrics"]["enumeration_burst"]
        self.assertTrue(b["reliable"])
        self.assertEqual((b["left_out"], m["p999"], m["threshold"], m["normal_clients_over"], m["left_out_clients_over"]), (2, 30, 45, 0, 2))
        self.assertNotIn("6.6.6.6", (s / "baseline.json").read_text() + (s / "observed.json").read_text())
        self.assertEqual([o["path"] for o in json.loads((s / "observed.json").read_text())], ["/home"])


class Proxy(unittest.TestCase):
    def test_settings(self):
        d = Path(tempfile.mkdtemp())
        g = '"130.211.0.0/22", "35.191.0.0/16"'
        for text, want in (("[proxy]\nclient_from_right = 0", 0), (f'[proxy]\nclient_from_right = 2\ntrusted = [{g}, "198.51.100.7/32"]', 2),
                           ("", "is missing"), ("[decoys]\nxff_from_right = 2", "replaces"), ("[proxy]\nclient_from_right = -1", "0 or more"), ("[proxy]\nclient_from_right = 1", "needs the proxies"),
                           ('[proxy]\nclient_from_right = 0\ntrusted = ["10.0.0.1"]', "empty"), ('[proxy]\nclient_from_right = 1\ntrusted = ["0.0.0.0/0"]', "too wide"),
                           (f"[proxy]\nclient_from_right = 2\ntrusted = [{g}]", "YOUR load balancer"), ((kit / "sites/example/site.toml").read_text().split("\n", 4)[4], "REPLACE_LB_IP")):
            (d / "site.toml").write_text('name = "x"\n' + text)
            if isinstance(want, int):
                self.assertEqual(Site(d).proxy()[0], want)
            else:
                with self.assertRaises(SystemExit) as e:
                    Site(d).proxy()
                self.assertIn(want, str(e.exception))

    def test_decoys_without_nginx(self):
        """A load balancer can send the decoy paths straight to the decoy: no gateway log, so the decoy log must alert."""
        for behind, place in (("true", 3), ("false", 2)):
            root = Path(tempfile.mkdtemp())
            for f in ("decoys", "elk", "ingress", "rules", "secops", "sentinel", "splunk", "tools", "wazuh"):
                shutil.copytree(kit / f, root / f)
            s = root / "sites/x"; s.mkdir(parents=True)
            (s / "site.toml").write_text(f'name="x"\nhosts=["h"]\nbase_url="http://h"\n[proxy]\nclient_from_right=2\ntrusted=["10.0.0.0/8"]\ndecoys_behind_nginx={behind}\n')
            (s / "paths.json").write_text('[{"path":"/","kind":"exact","from":"t"}]')
            (s / "headers.json").write_text('{"h":{"headers":{},"random_headers":[],"json_content_type":"application/json","missing_status":[404]}}')
            subprocess.run([sys.executable, str(root / "tools/build.py"), str(s)], check=True, capture_output=True)
            self.assertEqual(json.loads((s / "out/decoys/decoys.json").read_text())["xff_from_right"], place)
            rules = subprocess.run([sys.executable, str(s / "out/elk/install.py"), "--print"], check=True, capture_output=True, text=True).stdout
            self.assertEqual("not decoy.ip_source: xff" in rules, behind == "true")
            # A rule that counts paths must be a threshold rule: an ES|QL one alerts again at every run while the client is active.
            for r in json.loads(rules):
                if r["rule_id"].split("-", 2)[2] in ("path-spread", "slow-enumeration", "enumeration-burst"):
                    self.assertEqual((r["type"], r["threshold"]["field"], r["threshold"]["cardinality"][0]["field"]), ("threshold", ["source.ip"], "url.path"))


class Honeypot(unittest.TestCase):
    def ban(self, d, now, *a):
        sys.path.insert(0, str(kit / "ingress"))
        import ban, contextlib, io
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = ban.main(["--dir", str(d), *a], now=now)
        return code, (d / "banned.conf").read_text() if (d / "banned.conf").exists() else ""

    def test_divert_then_ban(self):
        d = Path(tempfile.mkdtemp())
        (d / "allowlist.txt").write_text("198.51.100.0/24\n"); (d / "proxies.txt").write_text("10.0.0.0/8\n")
        go = ("divert", "9.9.9.9", "--hours", "2", "--then-ban", "24", "--reason", "t")
        self.assertEqual(self.ban(d, 0, *go), (0, "9.9.9.9/32 2;\n"))
        self.ban(d, 3600, *go)                                # a second touch does not make it longer
        self.assertEqual(self.ban(d, 7100, "render")[1], "9.9.9.9/32 2;\n")
        self.assertEqual(self.ban(d, 7300, "render")[1], "9.9.9.9/32 1;\n")
        self.assertEqual(self.ban(d, 7400, *go)[1], "9.9.9.9/32 1;\n")   # nor does it turn a ban into a visit
        self.assertEqual(self.ban(d, 26 * 3600 + 1, "render")[1], "")
        self.ban(d, 200000, "add", "8.8.8.8", "--reason", "t")
        self.assertEqual(self.ban(d, 200001, "remove", "8.8.8.8"), (0, ""))
        self.assertEqual(self.ban(d, 200002, "remove", "8.8.8.8")[0], 1)
        self.assertEqual(self.ban(d, 200003, "divert", "8.8.8.8", "--reason", "t")[1], "8.8.8.8/32 2;\n")
        for ip in ("198.51.100.7", "10.1.1.1"):
            self.assertEqual(self.ban(d, 0, "divert", ip, "--reason", "t")[0], 1)

    def test_watch_reads_only_real_touches(self):
        d = Path(tempfile.mkdtemp())
        (d / "allowlist.txt").write_text(""); (d / "proxies.txt").write_text("")
        e = {"message": "decoy_touch", "decoy_id": "settings", "client_ip": "9.9.9.1", "client_ip_source": "xff"}
        lines = [e, {**e, "client_ip": "9.9.9.2", "client_ip_source": "peer"}, {**e, "client_ip": "9.9.9.3", "message": "honeypot_request"}, {**e, "client_ip": "9.9.9.4", "decoy_id": ""},
                 {**e, "client_ip": "9.9.9.5; rm"}, {**e, "client_ip": None}, {**e, "client_ip": "9.9.9.6", "time": "2020-01-01T00:00:00.123456789Z"}, {**e, "client_ip": "2001:db8::5"}]
        r = subprocess.run([sys.executable, str(kit / "ingress/ban.py"), "--dir", str(d), "watch", "--reload", "true"], input="junk\n{bad\n" + "\n".join(map(json.dumps, lines)) + "\n", capture_output=True, text=True, timeout=30)
        self.assertEqual((r.returncode, (d / "banned.conf").read_text()), (0, "2001:db8::/64 2;\n9.9.9.1/32 2;\n"), r.stderr)

    def test_scan(self):
        sys.path.insert(0, str(kit / "ingress"))
        import ban
        new = lambda mode: ban.Scan(mode, 5, 3600, 3, 600)
        feed = lambda s, items, t=0: [h for i, (kind, ip, path) in enumerate(items) if (h := s.hit(f"<190>kit: kit-scan {kind} {ip} {path}", t + i))]
        miss = lambda n, ip="9.9.9.1": [("missing", ip, f"/x{i}?a={i}") for i in range(n)]
        self.assertEqual(feed(new("divert"), miss(5)), [("9.9.9.1/32", "scan: 5 missing paths within 3600 s", True)])
        self.assertEqual(feed(new("divert"), miss(4)), [])
        self.assertEqual(feed(new("divert"), [("missing", "9.9.9.1", f"/logo.png?v={i}") for i in range(50)]), [])      # one broken link
        self.assertEqual(feed(new("divert"), [("missing", f"9.9.9.{i}", f"/x{i}") for i in range(50)]), [])               # many clients
        self.assertEqual(feed(new("divert"), [("blocked", "9.9.9.1", "/same")] * 3)[0][1], "scan: 3 requests refused by the WAF within 600 s")
        s = new("divert")
        self.assertEqual([s.hit(f"kit-scan missing 9.9.9.1 /x{i}", i * 1000) for i in range(20)], [None] * 20)             # slower than the window
        s = new("observe")
        self.assertEqual([h[2] for h in feed(s, miss(5)) + feed(s, miss(5), 100) + feed(s, miss(5), 4000)], [False, False])  # once an hour
        self.assertEqual(feed(new("off"), miss(50)), [])
        for mode in ("off", "observe", "divert"):
            self.assertEqual(feed(new(mode), [("secret", "2001:db8::5", "/login")]), [("2001:db8::/64", "fake secret in a body", True)])
        for junk in ("", "kit-scan ", "kit-scan missing", "kit-scan missing 9.9.9.9;x /", "kit-scan other 9.9.9.9 /"):
            self.assertIsNone(new("divert").hit(junk, 0))
        s = new("divert"); s.CLIENTS = 10
        feed(s, [("missing", f"10.0.{i >> 8}.{i & 255}", "/x") for i in range(1000)])
        self.assertEqual(len(s.seen["missing"]), 10)

    def test_scan_by_print(self):
        """One address, many people: only the one who scans is moved, and a new User-Agent at each request does not help."""
        sys.path.insert(0, str(kit / "ingress"))
        import ban
        new = lambda **k: ban.Scan("divert", 5, 3600, 3, 600, **k)
        feed = lambda s, items: [h[:2] for i, (pr, path) in enumerate(items) if (h := s.hit(f"kit-scan missing 9.9.9.1#{pr} {path}", i))]
        one = [(17, f"/x{i}") for i in range(5)]
        self.assertEqual(feed(new(), one), [("9.9.9.1/32#17", "scan: 5 missing paths within 3600 s")])
        self.assertEqual(feed(new(), [(p, f"/{p}/{i}") for p in (17, 45) for i in range(4)]), [])                   # two people, neither over the limit
        many = "scan: 15 missing paths within 3600 s, from several clients of this address"
        self.assertEqual(feed(new(), [(i % 200 + 1, f"/x{i}") for i in range(15)]), [("9.9.9.1/32", many)])
        self.assertEqual(feed(new(whole_ip=0), [(i % 200 + 1, f"/x{i}") for i in range(100)]), [])
        self.assertEqual(feed(new(by="ip"), one), [("9.9.9.1/32", "scan: 5 missing paths within 3600 s")])
        self.assertEqual(new().hit("kit-scan secret 9.9.9.1#17 /login", 0), ("9.9.9.1/32", "fake secret in a body", True))   # a sure sign: the whole address
        for bad in ("0", "257", "17;", "x", "-1", "٣"):
            self.assertIsNone(new().hit(f"kit-scan secret 9.9.9.1#{bad} /", 0), bad)

    def test_list_with_prints(self):
        d = Path(tempfile.mkdtemp())
        (d / "allowlist.txt").write_text("198.51.100.0/24\n"); (d / "proxies.txt").write_text("10.0.0.0/8\n")
        go = lambda now, net, cmd="divert", *a: self.ban(d, now, cmd, net, *{"remove": [], "add": ["--reason", "t"], "divert": ["--reason", "t", "--hours", "2", "--then-ban", "24"]}[cmd], *a)
        self.assertEqual(go(0, "9.9.9.9#17"), (0, "9.9.9.9/32 p,17=2,;\n"))
        self.assertEqual(go(60, "9.9.9.9#45")[1], "9.9.9.9/32 p,17=2,45=2,;\n")
        self.assertEqual(self.ban(d, 7230, "render")[1], "9.9.9.9/32 p,17=1,45=2,;\n")            # each one has its own time
        self.assertEqual(go(7240, "9.9.9.9#45", "remove")[1], "9.9.9.9/32 p,17=1,;\n")
        self.assertEqual(go(7250, "9.9.9.9")[1], "9.9.9.9/32 2;\n")                              # the whole address
        self.assertEqual(go(7260, "9.9.9.9#17")[1], "9.9.9.9/32 2;\n")                           # already covered
        self.assertEqual(go(7270, "9.9.9.9", "remove")[1], "")
        go(8000, "9.9.9.9#17"); self.assertEqual(go(8001, "9.9.9.9", "remove")[1], "")            # without a print: everybody there
        go(9000, "9.9.8.7#17")
        # A print inside a banned network must not open the door to the other prints: geo takes the narrowest network.
        self.assertEqual(go(9001, "9.9.8.0/24", "add")[1], "9.9.8.0/24 1;\n")
        for bad in ("9.9.9.9#0", "9.9.9.9#257", "9.9.9.9#1;", "9.9.9.9#", "198.51.100.7#17", "10.1.1.1#17"):
            self.assertEqual(go(9002, bad)[0], 1, bad)

    def test_load_balancer_settings(self):
        lb = 'trusted=["192.0.2.0/24"]\n'
        r, out = self.build("")
        self.assertIn('split_clients "$http_user_agent" $client_print {', (out / "ingress/ban-map.conf").read_text())
        self.assertIn('--scan-by, "print", --whole-ip, "3"]', (out / "ingress/k8s/ban-controller.yaml").read_text())
        r, out = self.build('client_address="proxy_protocol"\n' + lb)
        self.assertEqual(r.returncode, 0, r.stderr)
        t = (out / "ingress/ban-map.conf").read_text()
        self.assertTrue("real_ip_header proxy_protocol;" in t and "X-Forwarded-For;" not in t and "set_real_ip_from 192.0.2.0/24;" in t)
        self.assertEqual((out / "ingress/proxies.txt").read_text().splitlines()[1:], ["192.0.2.0/24"])
        self.assertEqual(json.loads((out / "decoys/decoys.json").read_text())["xff_from_right"], 1)
        r, out = self.build('client_address="proxy_protocol"\ntls_print_header="X-Client-JA4"\n' + lb)
        self.assertIn('split_clients "$http_x_client_ja4" $client_print {', (out / "ingress/ban-map.conf").read_text())
        for bad in ('client_address="proxy_protocol"\n', 'client_address="x"\n', 'tls_print_header="X-JA4"\n',              # without a load balancer the client writes the header
                    'client_address="proxy_protocol"\ntls_print_header="X;"\n' + lb, '[scan]\nby="x"\n', '[scan]\nwhole_ip=1\n'):
            self.assertNotEqual(self.build(bad)[0].returncode, 0, bad)

    def test_fast_and_accounts(self):
        sys.path.insert(0, str(kit / "ingress"))
        import ban
        new = lambda mode="divert", fast=5, fast_mode="divert": ban.Scan(mode, 100, 3600, 100, 600, fast, 10, fast_mode)
        feed = lambda s, items, step=1: [h for i, (kind, path) in enumerate(items) if (h := s.hit(f"kit-scan {kind} 9.9.9.1 {path}", i * step))]
        pages = [("page", f"/p{i}") for i in range(5)]
        self.assertEqual(feed(new(), pages), [("9.9.9.1/32", "scan: 5 different pages within 10 s", True)])
        self.assertEqual(feed(new(), pages, 3), [])                                                      # a person reads
        self.assertEqual(feed(new(), [("page", f"/p?x={i}") for i in range(50)], .1), [])                # the same page
        self.assertEqual(len(feed(new(), [("missing", "/a"), ("blocked", "/b"), ("page", "/c"), ("missing", "/d"), ("page", "/e")])), 1)   # all are paths it asked for
        self.assertEqual(feed(new(), [("missing", f"/i{i}.png") for i in range(50)], .1), [])            # the missing images of one page
        self.assertEqual([h[2] for h in feed(new(fast_mode="observe"), pages * 4, .1)], [False])
        for off in (new(fast=0), new(fast_mode="off"), new(mode="off")):
            self.assertEqual(feed(off, pages), [])
        self.assertEqual(feed(new(mode="off"), [("account", "/login")]), [("9.9.9.1/32", "decoy account in a login", True)])
        s = new(); s.CLIENTS = 10                                                                       # visitors do not push a scanner out
        s.hit("kit-scan missing 9.9.9.1 /x", 0)
        for i in range(100):
            s.hit(f"kit-scan page 10.0.0.{i} /", 0)
        self.assertIn("9.9.9.1/32", s.seen["missing"])

    def build(self, extra, paths='[{"path":"/","kind":"exact","from":"t"}]'):
        root = Path(tempfile.mkdtemp())
        for f in ("decoys", "elk", "ingress", "rules", "secops", "sentinel", "splunk", "tools", "wazuh"):
            shutil.copytree(kit / f, root / f)
        s = root / "sites/x"; s.mkdir(parents=True)
        (s / "site.toml").write_text('name="x"\nhosts=["h"]\nbase_url="http://h"\n[proxy]\nclient_from_right=0\n' + extra)
        (s / "headers.json").write_text('{"h":{"headers":{},"random_headers":[],"json_content_type":"application/json","missing_status":[404]}}')
        (s / "paths.json").write_text(paths)
        return subprocess.run([sys.executable, str(root / "tools/build.py"), str(s)], capture_output=True, text=True), s / "out"

    def test_decoy_accounts(self):
        r, out = self.build('[decoy_accounts]\nnames=["example-user-a", "example.user-b"]\n')
        self.assertEqual(r.returncode, 0, r.stderr)
        rx = re.search(r'"~\*(.*)" 1;', (out / "ingress/ban-map.conf").read_text().split("$decoy_account {")[1])[1]
        self.assertIn(rx, (out / "waf/site.conf").read_text())
        for body, want in (("username=example-user-a&password=x", True), ("a=1&user%5Bx=1&login=Example.User-B", True), ("email=example.user-b%40example.com&p=1", True), ('{"username": "example-user-a", "password": "x"}', True),
                           ('{"a":1,"user_email":"example.user-b@example.com"}', True), ("username=example-user-ab", False), ("username=examplexuser-b", False), ("message=ask+example.user-b+please", False),
                           ("username=example-user-a2&x=1", False), ("password=example-user-a", False), ("", False)):
            self.assertEqual(bool(re.search(rx, body, re.I)), want, body)
        self.assertIn("example-user-a|example\\.user-b", (out / "secops/decoy_account.yaral").read_text())
        shown = {r["id"]: r["body"] for r in json.loads((self.build('[decoy_accounts]\nnames=["example-user-a", "example-user-c"]\n')[1] / "decoys/decoys.json").read_text())["routes"] if r["id"] in ("users-file", "users-list")}
        self.assertEqual([shown["users-file"].count(n + ":") for n in ("example-user-a", "example-user-c")], [1, 1])
        self.assertEqual([u["login"] for u in json.loads(shown["users-list"])["users"]], ["example-user-a", "example-user-b", "example-user-c"])
        r, out = self.build("")
        self.assertNotIn("1000020", (out / "waf/site.conf").read_text())
        self.assertFalse((out / "secops/decoy_account.yaral").exists())
        for bad in ("admin", "supervisor", "a b c d e", 'x";evil', "Support"):
            r, _ = self.build(f"[decoy_accounts]\nnames=[{json.dumps(bad)}]\n")
            self.assertIn("[decoy_accounts]", r.stderr, bad)

    def test_generated_detection(self):
        used = '[{"path":"/","kind":"exact","from":"t"},{"path":"\\\\.php$","kind":"regex","from":"t"}]'
        r, out = self.build('[scan]\nfast=0\n[detection]\nai_clients=["ml-1"]\n[detection.override]\nsequential_records=77\n', used)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn(" page;", (out / "ingress/ban-map.conf").read_text())
        rules = {x["rule_id"][14:]: x for x in json.loads(subprocess.run([sys.executable, str(out / "elk/install.py"), "--print"], check=True, capture_output=True, text=True).stdout)}
        q = rules["script-file"]["query"]
        self.assertIn("url.path: *.jsp", q); self.assertNotIn("url.path: *.php", q); self.assertIn("url.path: */uploads/*.php", q)
        self.assertIn("records >= 77", rules["sequential-records"]["query"])
        self.assertIn('not host.name: ("ml-1")', rules["ai-service-call"]["query"])
        for f in (out / "secops").glob("*.yaral"):
            self.assertNotRegex(f.read_text(), r"@[A-Z_]+@", f.name)
        self.assertIn(" page;", (self.build("")[1] / "ingress/ban-map.conf").read_text())
        self.assertIn("unknown", self.build("[detection.override]\nenumeration_brust=1\n")[0].stderr)

    def test_siem_files(self):
        r, out = self.build('[decoy_accounts]\nnames=["example-user-a"]\n[detection]\nexclude_ips=["192.0.2.7"]\nai_clients=["ml-1"]\n[splunk]\nindex="websites"\n[sentinel]\ngateway_table="Nginx_CL"\n')
        self.assertEqual(r.returncode, 0, r.stderr)
        for d in ("wazuh", "sentinel", "splunk"):
            for f in (out / d).rglob("*.*"):
                self.assertNotRegex(f.read_text(), r"@[A-Z_]{3,}@", f.name)
        arm = [x["properties"] | {"id": x["name"]} for x in json.loads((out / "sentinel/analytics-rules.json").read_text())["resources"]]
        self.assertEqual(len({x["id"] for x in arm}), len(arm))
        minutes = lambda p: int(re.search(r"\d+", p)[0]) * {"M": 1, "H": 60, "D": 1440}[p[-1]]
        for x in arm:
            self.assertTrue(5 <= minutes(x["queryFrequency"]) <= minutes(x["queryPeriod"]) <= 14 * 1440, x["displayName"])
            self.assertIn(x["severity"], ("High", "Medium", "Low", "Informational"))
        self.assertTrue(any("Nginx_CL" in x["query"] and '"192.0.2.7"' in x["query"] for x in arm))
        self.assertIn("example-user-a", next(x["query"] for x in arm if "Entra" in x["displayName"]))
        import configparser
        conf = configparser.ConfigParser(interpolation=None, delimiters=("=",), comment_prefixes=("#",)); conf.optionxform = str
        conf.read([out / "splunk/default/savedsearches.conf", out / "splunk/default/macros.conf"])
        self.assertIn("index=websites", conf["kit_web"]["definition"])
        for n in conf.sections():
            q = conf[n].get("search") or conf[n]["definition"]
            bare = re.sub(r'"(?:\\.|[^"\\])*"', '""', q)               # without the strings
            self.assertNotIn('"', bare.replace('""', ""), n)
            for a, b in ("()", "[]"):
                self.assertEqual(bare.count(a), bare.count(b), n)
            self.assertLessEqual(set(re.findall(r"`(\w+)`", q)), set(conf.sections()), n)
            for x in re.findall(r'match\(\w+, "((?:\\.|[^"\\])*)"\)', q):
                re.compile(x)
        # Every rule that all of them can hold is in each of them.
        have = {"sentinel": " ".join(x["displayName"] for x in arm), "splunk": " ".join(conf.sections()), "wazuh": (out / "wazuh/etc/rules/agent_defense_rules.xml").read_text()}
        for words in ("Decoy path requested", "Decoy, then the application", "Fake secret of a decoy in use", "One fake secret from several addresses", "Login with a decoy account", "Name or marker of an attack framework", "SQL injection seen by the WAF",
                      "Many WAF matches", "Diagnostic page answered", "Script file where none should be", "Burst of missing paths", "Slow enumeration of missing paths", "Many different paths", "SQL injection probes in sequence",
                      "Many numbered records", "Client that declares itself as ARTEX"):
            for k, text in have.items():
                self.assertIn(words, text, k)
        r, out = self.build("")
        self.assertFalse((out / "sentinel/decoy_account_entra.kql").exists())
        self.assertNotIn("Entra", (out / "sentinel/analytics-rules.json").read_text())

    def test_watch_listens(self):
        import socket, time
        for mode, want in (("divert", "9.9.9.1/32 2;\n9.9.9.2/32 2;\n"), ("observe", "9.9.9.2/32 2;\n")):
            d = Path(tempfile.mkdtemp())
            (d / "allowlist.txt").write_text("198.51.100.0/24"); (d / "proxies.txt").write_text("")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
            p = subprocess.Popen([sys.executable, str(kit / "ingress/ban.py"), "--dir", str(d), "watch", "--reload", "true", "--listen", f"127.0.0.1:{port}", "--scan", mode, "--missing", "5"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            time.sleep(1)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                for m in [f"kit-scan missing {ip} /a{i}" for ip in ("9.9.9.1", "198.51.100.9") for i in range(5)] + ["kit-scan secret 9.9.9.2 /login"]:
                    s.sendto(m.encode(), ("127.0.0.1", port))
            time.sleep(1)
            out = p.communicate("", timeout=20)[0]
            self.assertEqual((d / "banned.conf").read_text(), want, out)
            told = [json.loads(l)["client"] for l in out.splitlines() if "would_divert" in l]
            self.assertEqual(told, ["9.9.9.1/32"] if mode == "observe" else [], out)   # never an allowlisted client

    def test_released_client_stays_free(self):
        import argparse
        sys.path.insert(0, str(kit / "ingress"))
        import ban
        go = lambda bans, now, cmd, **k: ban.change(bans, argparse.Namespace(cmd=cmd, net="9.9.9.9", hours=2, then_ban=24, reason="t", **k), {}, now)
        b = go(go({}, 100, "divert", touched=100), 200, "remove")
        self.assertEqual(ban.render(go(b, 210, "divert", touched=150)), "")              # an old line, read again
        self.assertEqual(ban.render(go(b, 210, "divert", touched=205)), "9.9.9.9/32 2;\n")   # a new touch
        with self.assertRaises(ValueError):
            ban.render({"9.9.9.9 1; } evil": {"until": 1, "reason": ""}})
        full = {f"10.{i >> 8}.{i & 255}.1/32": {"until": 1e9, "reason": ""} for i in range(ban.MAX_ENTRIES)}
        with self.assertRaises(ValueError):
            go(full, 0, "divert")

    def test_off_means_no_open_door(self):
        """Without the honeypot, a diverted client must get the ban and not the application."""
        r, out = self.build("")
        self.assertEqual(r.returncode, 0, r.stderr)
        text = (out / "ingress/ban-server.conf").read_text()
        self.assertNotIn("honeypot;", text)
        self.assertIn("if ($client_banned) { return 429; }", text)

    def test_one_used_path_drops_the_tree(self):
        root = Path(tempfile.mkdtemp())
        for f in ("decoys", "elk", "ingress", "rules", "secops", "sentinel", "splunk", "tools", "wazuh"):
            shutil.copytree(kit / f, root / f)
        s = root / "sites/x"; s.mkdir(parents=True)
        (s / "site.toml").write_text('name="x"\nhosts=["h"]\nbase_url="http://h"\n[proxy]\nclient_from_right=0\n')
        (s / "headers.json").write_text('{"h":{"headers":{},"random_headers":[],"json_content_type":"application/json","missing_status":[404]}}')
        (s / "paths.json").write_text('[{"path":"/example-console/items","kind":"exact","from":"t"}]')
        subprocess.run([sys.executable, str(root / "tools/build.py"), str(s)], check=True, capture_output=True)
        self.assertNotIn("example-console", (s / "out/ingress/decoy-locations.conf").read_text() + "".join(r["path"] for r in json.loads((s / "out/decoys/decoys.json").read_text())["routes"]))


class Headers(unittest.TestCase):
    def test_summary(self):
        a = [(f"/{i}", 200, [("Server", "x"), ("x-request-id", f"{i:032x}"), ("Set-Cookie", "s=SECRET"), ("X-Trace", f"aaaa-bbbb-{i:04}"), ("Content-Type", "application/json")]
              + ([("X-Rare", "1")] if i == 1 else [])) for i in range(1, 6)]
        r = headers.summarize(a)
        self.assertEqual((r["headers"], r["random_headers"]), ({"Server": "x"}, ["X-Request-Id"]))
        self.assertNotIn("SECRET", json.dumps(r))
        self.assertIsNone(headers.summarize(a[:2]))


if __name__ == "__main__":
    unittest.main()
