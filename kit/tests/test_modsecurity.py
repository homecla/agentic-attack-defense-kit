"""The same requests to the real ModSecurity (container) and to the converted rules must match the same rule ids."""
import http.client, json, subprocess, sys, tempfile, time
from pathlib import Path

kit = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(kit / "tests")]
import sim

ENGINE, NAME, PORT = "podman", "agent-kit-modsec-test", 18099
UA = {"User-Agent": "Mozilla/5.0"}
R = lambda path, query="", method="GET", headers=None, body="": dict(path=path, query=query, method=method, headers={**UA, **(headers or {})}, body=body, ip="203.0.113.5")
REQS = [R("/"), R("/", headers={"User-Agent": "SQLMap/1.9"}), R("/env"), R("/ENV/"), R("/%65nv"), R("/environment"), R("/actuator/env"), R("/phpinfoxphp"),
        R("/", method="TRACK"), R("/login", method="POST"), R("/a/oauth/token/", method="POST"), R("/login"), R("/example-decoy/settings.txt"), R("/example-decoy/settings%2etxt"), R("/x/example-decoy/settings.txt"), R("/example-decoy/settings.txt", "a=1"), R("/example-console/a"),
        R("/", headers={"X-Debug": "on"}), R("/", headers={"X-Debug": "ON"}), R("/", headers={"Referer": "http://EVIL.example"}), R("/private/a"), R("/privat"), R("/a.bak"), R("/a.bak", "x=1"),
        R("/", "redirect=http%3A%2F%2Fx"), R("/", "Redirect=https://x"), R("/", "redirect=/x"), R("/", method="PUT"), R("/admin"), R("/admin", headers={"X-Office": "yes"}),
        R("/admin", headers={"X-Office": "no"}), R("/", headers={"X-A": "ok", "X-B": "no"}), R("/", headers={"X-A": "ok"}), R("/", headers={"X-A": "ok", "X-B": "ok"}), R("/", "it's=12"), R("/", "it's=1"), R("/", "it's=1234"),
        *(R("/", headers={"User-Agent": u}) for u in ("artex-enrich/1.0", "Mozilla/5.0 (artex-recon)", "ArtExVerify/1.0", "norma/0.4", "norma/0.41", "smartex-agent/2.0", "Cartex/1.0", "hexstrike-http-framework/1")),
        R("/zzz-nonexistent-1"), R("/x", "state=notvalidb64!!"), R("/api", "t=eyJhbGciOiJub25lIn0.e30."), R("/", headers={"Authorization": "Bearer eyJhbGciOiJub25lIn0.e30."}),
        R("/", headers={"User-Agent": "Mozilla/5.0 (security-testing; authorized)"}), R("/", headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0) recon-audit"}), R("/zzzrandom12345"), R("/puzzles"),
        *(R("/form", method="POST", headers={"Content-Type": t}, body=b) for t, b in (
            ("application/x-www-form-urlencoded", "username=zz_no_such_user_9f3a%40h.example&password=x"), ("application/json", '{"username": "precheck.not-a-user@example.invalid"}'),
            ("application/x-www-form-urlencoded", "username=anna&password=x"), ("application/x-www-form-urlencoded", "username=example-user-a&password=x"),
            ("application/json", '{"user": "example.user-b", "password": "x"}'), ("application/x-www-form-urlencoded", "message=ask+example.user-b"))),
        R("/", headers={"Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.e30.x"}), R("/", headers={"X-ARTX-KEY": "1"}), R("/", headers={"X-ARTEX-Replay-Nonce": "a"})]


def main():
    d = Path(tempfile.mkdtemp())
    (d / "decoy.conf").write_text((kit / "tests/decoy-rule.conf").read_text())
    # On the engine nothing blocks: the test reads which rules matched.
    files = [d / "decoy.conf", kit / "rules/common.conf", kit / "tests/vectors.conf"]
    subprocess.run([sys.executable, str(kit / "tools/convert.py"), *map(str, files), "--out", str(d / "o"), "--partial"], check=True, stdout=subprocess.DEVNULL)
    (d / "all.conf").write_text("SecRuleEngine DetectionOnly\nSecRequestBodyAccess On\nSecAuditEngine On\nSecAuditLogFormat JSON\nSecAuditLogType Serial\nSecAuditLogParts ABHZ\n"
                                "SecAuditLog /dev/stdout\n" + "\n".join(f.read_text() for f in files))
    (d / "nginx.conf").write_text("load_module modules/ngx_http_modsecurity_module.so;\nevents {}\nhttp { access_log off; server { listen 8080; modsecurity on; modsecurity_rules_file /t/all.conf;\n"
                                  " location / { return 200 ok; } } }\n")
    (d / "nginx.conf").write_text((d / "nginx.conf").read_text().replace("return 200 ok;", "root /usr/share/nginx/html; try_files /index.html =404;"))
    subprocess.run([ENGINE, "rm", "-f", NAME], capture_output=True)
    subprocess.run([ENGINE, "run", "-d", "--name", NAME, "-p", f"127.0.0.1:{PORT}:8080", "-v", f"{d}:/t:ro", "--entrypoint", "nginx",
                    "docker.io/owasp/modsecurity-crs:nginx-alpine", "-c", "/t/nginx.conf", "-g", "daemon off; pid /tmp/n.pid; error_log /dev/stderr;"], check=True, stdout=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                http.client.HTTPConnection("127.0.0.1", PORT, timeout=2).request("GET", "/ready"); break
            except OSError:
                time.sleep(.2)
        time.sleep(1)
        for i, r in enumerate(REQS):
            c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=5)
            c.request(r["method"], r["path"] + ("?" + r["query"] if r["query"] else ""), r["body"] or None, {**r["headers"], "X-Case": str(i)})
            c.getresponse().read()
        time.sleep(1)
        logs = subprocess.run([ENGINE, "logs", NAME], capture_output=True, text=True)
    finally:
        subprocess.run([ENGINE, "rm", "-f", NAME], capture_output=True)
    real = {}
    for l in logs.stdout.splitlines():
        if l.startswith("{"):
            t = json.loads(l)["transaction"]
            h = {k.lower(): v for k, v in t["request"]["headers"].items()}
            if "x-case" in h:
                real[int(h["x-case"])] = sorted({int(m["details"]["ruleId"]) for m in t["messages"]})
    if len(real) != len(REQS):
        print(logs.stderr[-1500:])
    acl, sh, bad = json.loads((d / "o/alibaba/custom_acl.json").read_text()), (d / "o/cloud-armor.sh").read_text(), 0
    az = {n: json.loads((d / f"o/azure/{n}.json").read_text()) for n in ("application-gateway", "front-door")}
    cf = json.loads((d / "o/cloudflare/rules.json").read_text())
    # What a platform cannot hold is in the report, and is not expected here.
    lost = {n: {int(l.split("|")[1]) for l in (d / "o/report.md").read_text().splitlines() if "**NO**" in l and f"| {p} |" in l and l.split("|")[1].strip().isdigit()}
            for n, p in (("application-gateway", "Azure App Gateway"), ("front-door", "Azure Front Door"), ("cloudflare", "Cloudflare"))}
    print("not converted:", {n: sorted(v) for n, v in lost.items()})
    for i, r in enumerate(REQS):
        for n, got in [(n, sim.azure(t, r, full)) for n, t in az.items() for full in (False, True)] + [("cloudflare", sim.cloudflare(cf, r))]:
            expect = [x for x in real.get(i) or [] if x not in lost[n]]
            if got != expect:
                bad += 1
                print("DIFFERENT", n, r["method"], r["path"], r["query"], r["headers"], r["body"], "modsecurity", expect, "converted", got)
        want, a, b = real.get(i), sorted(sim.armor(sh, r)), sim.alibaba(acl, r)
        if not want == a == b:
            bad += 1
            print("DIFFERENT", r["method"], r["path"], r["query"], r["headers"], "modsecurity", want, "cloud armor", a, "alibaba", b)
    print(f"{len(REQS)} requests, {sum(bool(v) for v in real.values())} matched some rule, {len(set(sum(real.values(), [])))} distinct rules seen, {bad} different")
    return bad or len(real) != len(REQS)


if __name__ == "__main__":
    sys.exit(main())
