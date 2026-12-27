"""A forged X-Forwarded-For must not change who we see: nginx log, decoy log, baseline and ban.

Real nginx and real decoy in containers. A second nginx plays the load balancer: it appends "<client>, <its own public IP>" as Google documents.
client -> lb -> gateway (generated ban-map, ban-server, decoy-locations) -> decoy
"""
import json, os, shutil, subprocess, sys, tempfile, time
from pathlib import Path

kit = Path(__file__).resolve().parents[1]
ENGINE, NET, IMAGE = "podman", "agent-kit-proxy-test", "docker.io/library/nginx:stable-alpine"
BASE, LB_IP, FORGED = "10.211.77.", "198.51.100.7", "6.6.6.6"
IP = {"decoy": BASE + "10", "gw": BASE + "11", "lb": BASE + "12", "victim": BASE + "21", "attacker": BASE + "22"}
name = lambda n: f"{NET}-{n}"
failed = 0


def run(*a, check=True):
    r = subprocess.run(a, capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(map(str, a))}\n{r.stdout[-800:]}{r.stderr[-1500:]}")
    return r


def is_(what, got, want):
    global failed
    failed += got != want
    print("ok  " if got == want else "FAIL", what, "" if got == want else f": got {got}, want {want}")


def clean():
    for n in IP:
        run(ENGINE, "rm", "-f", "-t", "0", name(n), check=False)
    run(ENGINE, "network", "rm", NET, check=False)


def start(n, *args, entry="nginx"):
    run(ENGINE, "run", "-d", "--name", name(n), "--network", NET, "--ip", IP[n], *args[0], "--entrypoint", entry, IMAGE, *args[1:])


def get(who, path, to="lb", forged=None, ua="Browser/1.0", port=80, extra=()):
    """Status and headers, asked by the container `who`."""
    r = run(ENGINE, "exec", name(who), "curl", "-s", "-o", "/dev/null", "-D", "-", "-H", "Host: app.example.com", "-A", ua, *(x for h in extra for x in ("-H", h)), *(["-H", f"X-Forwarded-For: {forged}"] if forged else []), f"http://{IP[to]}:{port}{path}")
    return int(r.stdout.split()[1]), r.stdout


def site(root, proxy):
    s = root / "sites/x"
    shutil.rmtree(s, ignore_errors=True); s.mkdir(parents=True)
    (s / "site.toml").write_text('name="x"\nhosts=["app.example.com"]\nbase_url="http://app.example.com"\n[proxy]\n' + proxy)
    (s / "paths.json").write_text('[{"path":"/","kind":"exact","from":"test"}]')
    (s / "headers.json").write_text(json.dumps({"app.example.com": {"headers": {}, "random_headers": [], "json_content_type": "application/json", "missing_status": [404]}}))
    run(sys.executable, str(kit / "tools/build.py"), str(s))
    return s


def main():
    root = Path(tempfile.mkdtemp())
    for f in kit.iterdir():
        if f.is_dir() and f.name in ("decoys", "elk", "ingress", "rules", "secops", "sentinel", "splunk", "tools", "wazuh"):
            shutil.copytree(f, root / f.name)
    s = site(root, f'client_from_right = 2\ntrusted = ["{IP["lb"]}/32", "{LB_IP}/32"]\n')
    c, bans = root / "c", root / "c/bans"
    bans.mkdir(parents=True)
    for f in ("ban-map.conf", "ban-server.conf", "decoy-locations.conf"):
        shutil.copy(s / "out/ingress" / f, c)
    (bans / "allowlist.txt").write_text(""); (bans / "banned.conf").write_text("")
    ban = lambda *a: run(sys.executable, str(s / "out/ingress/ban.py"), "--dir", str(bans), *a, check=False)
    is_("ban.py stops without proxies.txt", ban("add", "9.9.9.9", "--reason", "t").returncode, 1)
    shutil.copy(s / "out/ingress/proxies.txt", bans)
    (c / "gw.conf").write_text("""events {}
http {
  log_format test '$remote_addr|$realip_remote_addr|$http_x_forwarded_for|$time_iso8601|$host|$request_method|$request_uri|$status';
  log_format print 'PRINT $remote_addr $client_print $request_uri';
  access_log /dev/stdout test; access_log /dev/stdout print;
  include /c/ban-map.conf;
  server { listen 80; listen 82 proxy_protocol; include /c/ban-server.conf; include /c/decoy-locations.conf; location / { root /usr/share/nginx/html; try_files /index.html =404; } }
}
""")
    # Port 80 and 81: the same load balancer with two TLS clients behind the same address. 82: a TCP load balancer.
    (c / "lb.conf").write_text("""events {}
stream { server { listen 82; proxy_pass %s:82; proxy_protocol on; } }
http {
  map $server_port $ja4 { 80 t13d1516h2_browser; 81 t13i1909h1_tool; }
  map $http_x_forwarded_for $sent { "" ""; default "$http_x_forwarded_for,"; }
  server { listen 80; listen 81; location / { proxy_pass http://%s; proxy_set_header Host $host; proxy_set_header X-Client-JA4 $ja4; proxy_set_header X-Forwarded-For "$sent$remote_addr,%s"; } }
}
""" % (IP["gw"], IP["gw"], LB_IP))
    arch = run(ENGINE, "info", "--format", "{{.Host.Arch}}").stdout.strip()
    subprocess.run(["go", "build", "-o", str(c / "decoy"), "."], cwd=s / "out/decoys", check=True, env={**os.environ, "GOOS": "linux", "GOARCH": arch, "CGO_ENABLED": "0"})
    shutil.copy(s / "out/decoys/decoys.json", c)
    host = "decoy-svc.decoy-ns.svc.cluster.local"
    # The generated file asks for port 80 of the Kubernetes Service; the decoy listens on 8080.
    (c / "decoy-locations.conf").write_text((c / "decoy-locations.conf").read_text().replace(f"http://{host};", f"http://{IP['decoy']}:8080;"))
    vol = ["-v", f"{c}:/c:ro", "-v", f"{bans}:/etc/nginx/bans:ro"]
    clean()
    try:
        run(ENGINE, "network", "create", "--subnet", BASE + "0/24", NET)
        start("decoy", [*vol, "-e", "DECOY_SEED=0123456789abcdef0123456789abcdef", "-w", "/c"], *DECOY_ARGS, entry="/c/decoy")
        start("gw", vol, "-c", "/c/gw.conf", "-g", "daemon off;")
        start("lb", vol, "-c", "/c/lb.conf", "-g", "daemon off;")
        for n in ("victim", "attacker"):
            start(n, [], "600", entry="sleep")
        time.sleep(2)

        is_("an ordinary client gets the page", get("victim", "/")[0], 200)
        is_("the decoy answers", get("attacker", "/example-decoy/settings.txt", forged=FORGED)[0], 200)
        get("attacker", "/x", forged=f"{FORGED}, {IP['victim']}")      # tries to pass for the victim
        get("attacker", "/direct", to="gw", forged=f"{IP['victim']}, {LB_IP}")   # past the load balancer
        time.sleep(.5)
        log = run(ENGINE, "logs", name("gw")).stdout.splitlines()
        seen = {l.split("|")[6]: l.split("|")[0] for l in log if l.count("|") == 7}
        for path in ("/example-decoy/settings.txt", "/x", "/direct"):
            is_(f"nginx log, {path}", seen.get(path), IP["attacker"])
        is_("nginx log, the ordinary client", seen.get("/"), IP["victim"])
        d = [json.loads(l) for l in run(ENGINE, "logs", name("decoy")).stdout.splitlines() if "decoy_touch" in l]
        is_("decoy log", [(e["client_ip"], e["client_ip_source"]) for e in d], [(IP["attacker"], "xff")])

        # A log of the kind most servers have: the address of the load balancer, and the header as it came.
        raw = root / "raw"; raw.mkdir()
        (raw / "a.log").write_text("".join("|".join(l.split("|")[1:]) + "\n" for l in log if l.count("|") == 7 and "|/direct|" not in l))
        fmt = root / "f.conf"
        fmt.write_text("log_format t '$remote_addr|$http_x_forwarded_for|$time_iso8601|$host|$request_method|$request_uri|$status';")
        base = lambda: run(sys.executable, str(root / "tools/baseline.py"), str(s), str(raw), "--conf", str(fmt), check=False)
        r = base()
        b = json.loads((s / "baseline.json").read_text()) if (s / "baseline.json").exists() else {}
        # Two clients: the victim, and the attacker, left out because of the decoy. A forged address would be a third one.
        is_("baseline, clients and left out", (b.get("clients"), b.get("left_out"), b.get("from_proxies")), (1, 1, 0))
        is_("baseline, no warning on the proxies", "not in [proxy] trusted" in r.stderr, False)

        for bad in (IP["lb"], LB_IP, BASE + "0/24"):
            r = ban("add", bad, "--reason", "t")
            is_(f"ban.py refuses {bad}", (r.returncode, "a proxy" in r.stderr, (bans / "banned.conf").read_text()), (1, True, ""))
        is_("ban.py accepts the attacker", ban("add", seen.get("/example-decoy/settings.txt") or "0.0.0.0", "--reason", "t").returncode, 0)
        run(ENGINE, "exec", name("gw"), "nginx", "-c", "/c/gw.conf", "-s", "reload")
        time.sleep(1)
        code, head = get("attacker", "/", forged=FORGED)
        is_("banned, with a forged header", (code, "retry-after: 43200" in head.lower()), (429, True))
        is_("banned, passing for the victim", get("attacker", "/", forged=IP["victim"])[0], 429)
        is_("banned, past the load balancer", get("attacker", "/", to="gw", forged=IP["victim"])[0], 429)
        is_("the ordinary client still gets the page", get("victim", "/")[0], 200)

        # Many people behind one address, and all of it behind the load balancer.
        def reload():
            run(ENGINE, "exec", name("gw"), "nginx", "-c", "/c/gw.conf", "-s", "reload"); time.sleep(1)
        def seen_as(path):
            time.sleep(.4)
            return next(tuple(l.split()[1:3]) for l in run(ENGINE, "logs", name("gw")).stdout.splitlines() if l.startswith("PRINT ") and l.endswith(" " + path))
        ban("remove", IP["attacker"]); reload()
        get("attacker", "/p-tool", ua="tool/7", forged=IP["victim"]); get("attacker", "/p-person", ua="Browser/9")
        (ip, tool), (ip2, person) = seen_as("/p-tool"), seen_as("/p-person")
        is_("two clients of one address: same address, two prints", (ip, ip2, tool != person), (IP["attacker"], IP["attacker"], True))
        is_("ban.py takes the address with the print", ban("add", f"{ip}#{tool}", "--reason", "t").returncode, 0); reload()
        three = lambda **k: [get("attacker", "/", ua="tool/7", **k)[0], get("attacker", "/", ua="Browser/9", **k)[0], get("victim", "/", ua="tool/7", **k)[0]]
        is_("only that client is banned: not its neighbour, not the same tool elsewhere", three(), [429, 200, 200])
        is_("a forged address does not help", get("attacker", "/", ua="tool/7", forged=IP["victim"])[0], 429)
        ban("add", f"{ip}#{person}", "--reason", "t"); reload()
        is_("a second print of the same address", three(), [429, 429, 200])
        is_("ban.py refuses a print of the load balancer", ban("add", f"{IP['lb']}#{tool}", "--reason", "t").returncode, 1)
        ban("remove", ip); reload()
        is_("without a print, remove frees them all", three(), [200, 200, 200])

        # The TLS print, written by the load balancer: a new User-Agent changes nothing, and a forged header neither.
        s = site(root, f'client_from_right = 2\ntrusted = ["{IP["lb"]}/32", "{LB_IP}/32"]\ntls_print_header = "X-Client-JA4"\n')
        shutil.copy(s / "out/ingress/ban-map.conf", c); reload()
        get("attacker", "/t1", port=81, ua="a"); get("attacker", "/t2", port=81, ua="b", extra=["X-Client-JA4: t13d1516h2_browser"]); get("attacker", "/t3", ua="a")
        a1, a2, a3 = seen_as("/t1"), seen_as("/t2"), seen_as("/t3")
        is_("the TLS print stays, whatever the client writes", (a1 == a2, a1 != a3, a1[0]), (True, True, IP["attacker"]))

        # A TCP load balancer: no X-Forwarded-For, the address is in the PROXY protocol.
        s = site(root, f'client_from_right = 0\nclient_address = "proxy_protocol"\ntrusted = ["{IP["lb"]}/32"]\n')
        shutil.copy(s / "out/ingress/ban-map.conf", c); shutil.copy(s / "out/decoys/decoys.json", c)
        run(ENGINE, "restart", "-t", "0", name("decoy")); reload()
        before = run(ENGINE, "logs", name("decoy")).stdout.count("decoy_touch")
        get("attacker", "/pp", port=82, forged=IP["victim"]); get("attacker", "/example-decoy/settings.txt", port=82, forged=IP["victim"])
        is_("PROXY protocol: nginx has the client, not the load balancer", seen_as("/pp")[0], IP["attacker"])
        time.sleep(.5)
        d = [json.loads(l) for l in run(ENGINE, "logs", name("decoy")).stdout.splitlines() if "decoy_touch" in l][before:]
        is_("PROXY protocol: so has the decoy", [e["client_ip"] for e in d], [IP["attacker"]])

        # Counter-check: with the load balancer missing from trusted the kit must be wrong, and say so.
        s = site(root, f'client_from_right = 2\ntrusted = ["{IP["lb"]}/32"]\n')
        is_("counter-check, baseline names the missing proxy", LB_IP in base().stderr, True)
        (bans / "banned.conf").write_text("")
        shutil.copy(s / "out/ingress/ban-map.conf", c)
        run(ENGINE, "exec", name("gw"), "nginx", "-c", "/c/gw.conf", "-s", "reload")
        time.sleep(1)
        get("victim", "/counter")
        time.sleep(.5)
        is_("counter-check, nginx takes the load balancer for the client",
            [l.split("|")[0] for l in run(ENGINE, "logs", name("gw")).stdout.splitlines() if "|/counter|" in l], [LB_IP])
    finally:
        clean()
    print("all ok" if not failed else f"{failed} FAILED")
    return bool(failed)


DECOY_ARGS = ["-config", "/c/decoys.json"]
if __name__ == "__main__":
    sys.exit(main())
