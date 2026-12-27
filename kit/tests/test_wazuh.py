"""The generated rules in a real Wazuh 4 (container): events of every kind, and the rules that must fire. No agent, no dashboard: only its log test."""
import json, shutil, subprocess, sys, tempfile, time
from pathlib import Path

kit = Path(__file__).resolve().parents[1]
ENGINE, NAME, IMAGE = "podman", "agent-kit-wazuh-test", "docker.io/wazuh/wazuh-manager:4.14.12"
# Inside the container: one session with the rule test of the analysis engine, so that the counters live from one event to the next.
CLIENT = r'''
import json, socket, struct, sys
token = None
for line in open("/tmp/events"):
    req = {"version": 1, "origin": {"name": "t", "module": "t"}, "command": "log_processing", "parameters": {"event": line.rstrip("\n"), "log_format": "syslog", "location": "t", **({"token": token} if token else {})}}
    s = socket.socket(socket.AF_UNIX); s.connect("/var/ossec/queue/sockets/logtest"); d = json.dumps(req).encode()
    s.sendall(struct.pack("<I", len(d)) + d)
    def get(n):
        b = b""
        while len(b) < n:
            c = s.recv(n - len(b))
            if not c: raise SystemExit("closed")
            b += c
        return b
    r = json.loads(get(struct.unpack("<I", get(4))[0])); s.close()
    data = r.get("data", {}); token = data.get("token", token); out = data.get("output", {})
    print(json.dumps({"rule": out.get("rule", {}).get("id"), "level": out.get("rule", {}).get("level"), "description": out.get("rule", {}).get("description"), "data": out.get("data"), "messages": [m for m in data.get("messages", []) if "Session" not in m]}))
'''


def web(ip, uri, status=200, banned="0", ua="Mozilla/5.0"):
    return "kit-web: " + json.dumps({"time": "2030-01-01T10:00:00+00:00", "client_ip": ip, "host": "h", "method": "GET", "uri": uri, "status": status, "bytes": 1, "duration": 0.1, "user_agent": ua, "referer": "", "request_id": "a", "banned": banned}, separators=(",", ":"))


def waf(ip, *ids):
    return "kit-web: " + json.dumps({"transaction": {"client_ip": ip, "time_stamp": "x", "request": {"method": "GET", "uri": "/x"}, "response": {"http_code": 403}, "messages": [{"message": "m", "details": {"ruleId": i}} for i in ids]}}, separators=(",", ":"))


def decoy(ip, source, message="decoy_touch", **k):
    return "kit-decoy: " + json.dumps({"severity": "WARNING", "message": message, "decoy_id": "settings", "client_ip": ip, "client_ip_source": source, "path": "/x", **k}, separators=(",", ":"))


def cases(site, th, path):
    """(what, events, the rule that the last one must give, rules that must not appear)"""
    n = 0

    def ip():
        nonlocal n
        n += 1
        return f"10.0.{n // 250}.{n % 250 + 1}"
    a = [ip() for _ in range(40)]
    alerts = {"110541", "110542", "110561", "110571", "110580", "110552", "110536", "110514", "110515"}
    yield "ordinary page", [web(a[0], "/about?x=1")], "110530", alerts
    yield "decoy", [web(a[1], path + "?a=1")], "110521", set()
    yield "decoy, other case and a slash", [web(a[1], path.upper() + "/")], "110521", set()
    yield "a path that only starts like a decoy", [web(a[1], path + "x")], None, {"110521"}
    yield "excluded address", [web("192.0.2.77", path)], None, {"110521"}
    yield "script file", [web(a[2], "/files/a.jsp")], "110531", set()
    yield "script file, missing", [web(a[2], "/files/a.jsp", 404)], "110540", {"110531"}
    yield "diagnostic page", [web(a[3], "/metrics")], "110532", set()
    yield "declared user agent", [web(a[3], "/", ua="ARTEX-Assessment/1.0")], "110533", set()
    yield "decoy account", [waf(a[4], "1000020")], "110511", set()
    yield "framework marker", [waf(a[4], "920350", "1000141")], "110512", set()
    yield "WAF record without a rule", [waf(a[4])], None, {"110510"}
    yield "SQL injection, some", [waf(a[5], "942100")] * th["waf_sqli"], "110514", set()
    yield "SQL injection, one", [waf(a[6], "942100")], "110513", {"110514"}
    yield "WAF pressure", [waf(a[7], "920350")] * th["waf_matches"], "110515", set()
    yield "burst of missing paths", [web(a[8], f"/no{i}", 404) for i in range(th["enumeration_burst"])], "110541", set()
    yield "one short of a burst", [web(a[9], f"/no{i}", 404) for i in range(th["enumeration_burst"] - 1)], "110540", {"110541"}
    yield "one broken link, many times", [web(a[10], f"/logo?v={i}", 404) for i in range(th["enumeration_burst"] * 2)], "110540", {"110541"}
    yield "missing paths of many clients", [web(f"10.9.{i // 250}.{i % 250}", f"/no{i}", 404) for i in range(th["enumeration_burst"] * 2)], "110540", {"110541"}
    yield "SQL probes in sequence", [web(a[11], u) for u in ("/item?id=1%27", "/item?id=1-", "/item?id=1%22")], "110536", set()
    yield "SQL probes on two paths", [web(a[12], u) for u in ("/item?id=1%27", "/other?id=1-", "/item?id=1%22")], "110530", {"110536"}
    yield "description, then the API", [web(a[13], "/openapi.json")] + [web(a[13], f"/api/x{i}") for i in range(th["api_calls"])], "110552", set()
    yield "the API alone", [web(a[14], f"/api/x{i}") for i in range(th["api_calls"] * 2)], "110530", {"110552"}
    yield "decoy, then the application", [web(a[15], path)] + [web(a[15], "/about")] * th["after_decoy"], "110561", set()
    yield "decoy of one, pages of another", [web(a[16], path)] + [web(a[17], "/about")] * th["after_decoy"] * 2, "110530", {"110561"}
    yield "numbered records", [web(a[18], f"/orders/{i}") for i in range(th["sequential_records"])], "110571", set()
    yield "one record, many times", [web(a[19], f"/orders/7?i={i}") for i in range(th["sequential_records"] * 2)], "110570", {"110571"}
    yield "records of two kinds", [web(a[20], f"/{'orders' if i % 2 else 'users'}/{i}") for i in range(th["sequential_records"])], "110570", {"110571"}
    yield "many paths", [web(a[21], f"/page-{i}x") for i in range(th["path_spread"])], "110580", set()
    yield "diverted client", [web(a[22], f"/no{i}", 404, "2") for i in range(th["enumeration_burst"] * 2)], None, {"110540", "110541"}
    yield "decoy log, through nginx", [decoy(a[23], "xff")], "110601", set()
    yield "decoy log, past nginx", [decoy(a[23], "peer")], "110602", set()
    yield "fake secret", [decoy(a[24], "xff", "honeypot_request", honeytoken="settings/db")], "110603", set()
    yield "one fake secret, two addresses", [decoy(a[26], "xff", "honeypot_request", honeytoken="files/k"), decoy(a[27], "xff", "honeypot_request", honeytoken="files/k")], "110604", set()
    yield "one fake secret, one address, many times", [decoy(a[28], "xff", "honeypot_request", honeytoken="files/m")] * 6, "110603", {"110604"}
    yield "two fake secrets, two addresses", [decoy(a[29], "xff", "honeypot_request", honeytoken="files/x"), decoy(a[30], "xff", "honeypot_request", honeytoken="files/y")], "110603", {"110604"}
    yield "honeypot request without a secret", [decoy(a[24], "xff", "honeypot_request")], None, {"110601", "110602", "110603"}
    yield "decoy Secret", ["kit-audit: " + json.dumps({"verb": "get", "user": {"username": "u"}, "objectRef": {"resource": "secrets", "namespace": "REPLACE_DECOY_NAMESPACE"}})], "110610", set()
    yield "another Secret", ["kit-audit: " + json.dumps({"verb": "get", "user": {"username": "u"}, "objectRef": {"resource": "secrets", "namespace": "other"}})], None, {"110610"}
    yield "AI service", [json.dumps({"host": {"name": "srv1"}, "dns": {"question": {"name": "api.deepseek.com"}}})], "110620", set()
    yield "AI service, allowed host", [json.dumps({"host": {"name": "ml-1"}, "dns": {"question": {"name": "api.deepseek.com"}}})], None, {"110620"}
    yield "a name in the user agent is not an address", [web(a[25], "/about", ua='"client_ip":"10.1.1.1"')], "110530", set()


def main():
    root = Path(tempfile.mkdtemp())
    for f in ("decoys", "elk", "ingress", "rules", "secops", "sentinel", "splunk", "tools", "wazuh"):
        shutil.copytree(kit / f, root / f)
    s = root / "sites/x"; s.mkdir(parents=True)
    (s / "site.toml").write_text('name="x"\nhosts=["h"]\nbase_url="http://h"\n[proxy]\nclient_from_right=0\n[detection]\nexclude_ips=["192.0.2.77"]\nai_clients=["ml-1"]\n[detection.override]\nenumeration_burst=12\nslow_enumeration=60\npath_spread=80\nsequential_records=15\n')
    (s / "headers.json").write_text('{"h":{"headers":{},"random_headers":[],"json_content_type":"application/json","missing_status":[404]}}')
    (s / "paths.json").write_text('[{"path":"/","kind":"exact","from":"t"}]')
    subprocess.run([sys.executable, str(root / "tools/build.py"), str(s)], check=True, stdout=subprocess.DEVNULL)
    site = json.loads((s / "out/elk/site.json").read_text())
    counts = {}
    exec(next(l for l in (kit / "tools/build.py").read_text().splitlines() if l.startswith("COUNTS")), counts)
    th = {**site["thresholds"], **counts["COUNTS"]}
    todo = list(cases(site, th, site["decoys"][0]))
    (root / "events").write_text("".join(e + "\n" for _, ev, _, _ in todo for e in ev)); (root / "client.py").write_text(CLIENT)
    run = lambda *a, **k: subprocess.run([ENGINE, *a], capture_output=True, text=True, **k)
    run("rm", "-f", NAME)
    # Only the analysis engine: the rest of Wazuh is not needed here.
    r = run("run", "-d", "--name", NAME, "--network", "none", "--memory", "1500m", "--entrypoint", "sleep", IMAGE, "600"); assert not r.returncode, r.stderr
    try:
        sh = lambda c: run("exec", "-u", "0", NAME, "sh", "-c", c)
        # The image keeps etc/ aside, and copies it at the first start.
        sh("[ -f /var/ossec/etc/ossec.conf ] || cp -a /var/ossec/data_tmp/permanent/var/ossec/. /var/ossec/; cp -an /var/ossec/data_tmp/exclusion/var/ossec/. /var/ossec/ 2>/dev/null")
        for f, to in ((s / "out/wazuh/etc/rules/agent_defense_rules.xml", "/var/ossec/etc/rules/"), (s / "out/wazuh/etc/decoders/agent_defense_decoders.xml", "/var/ossec/etc/decoders/"), (root / "events", "/tmp/events"), (root / "client.py", "/tmp/client.py")):
            r = run("cp", str(f), f"{NAME}:{to}"); assert not r.returncode, r.stderr
        sh("chown root:wazuh /var/ossec/etc/rules/agent_defense_rules.xml /var/ossec/etc/decoders/agent_defense_decoders.xml; chmod 660 /var/ossec/etc/rules/agent_defense_rules.xml /var/ossec/etc/decoders/agent_defense_decoders.xml")
        r = sh("/var/ossec/bin/wazuh-analysisd -t")
        bad = [l for l in (r.stdout + r.stderr).splitlines() if "ERROR" in l or "WARNING" in l or "CRITICAL" in l]
        print("rules load:", r.returncode, *bad[:15], sep="\n  ")
        sh("/var/ossec/bin/wazuh-db; /var/ossec/bin/wazuh-analysisd"); time.sleep(8)
        r = sh("/var/ossec/framework/python/bin/python3 /tmp/client.py")
        got = [json.loads(l) for l in r.stdout.splitlines() if l.startswith("{")]
        if len(got) != sum(len(c[1]) for c in todo):
            print(len(got), "answers", r.stdout[-500:], r.stderr[-1500:], sh("tail -20 /var/ossec/logs/ossec.log").stdout)
            return 1
    finally:
        run("rm", "-f", "-t", "0", NAME)
        if "--keep" not in sys.argv: shutil.rmtree(root)
    failed, i = 0, 0
    for what, ev, want, never in todo:
        g = got[i:i + len(ev)]; i += len(ev)
        ids = {x["rule"] for x in g}
        ok = (want is None or g[-1]["rule"] == want) and not ids & never
        failed += not ok
        print("ok  " if ok else "FAIL", what, "" if ok else f": last {g[-1]}, want {want}, seen {ids}")
    print("all ok" if not failed else f"{failed} FAILED", f"({len(got)} events)")
    return bool(failed)


if __name__ == "__main__":
    sys.exit(main())
