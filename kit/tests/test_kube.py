"""ban.py in a real Kubernetes cluster: a kind cluster of its own, deleted at the end (--keep leaves it).

Two nginx pods with the agent, two decoys, one controller. The kubeconfig is a temporary file: yours is not touched.
"""
import json, os, re, shutil, subprocess, sys, tempfile, time
from pathlib import Path

kit = Path(__file__).resolve().parents[1]
CLUSTER, ENGINE = "agent-kit-test", "podman"
root = Path(tempfile.mkdtemp())
env = {**os.environ, "KIND_EXPERIMENTAL_PROVIDER": ENGINE, "KUBECONFIG": str(root / "kubeconfig")}
NS = "ingress-nginx"
failed = 0


def run(*a, check=True, stdin=None, cwd=None):
    r = subprocess.run(a, capture_output=True, text=True, env=env, input=stdin, cwd=cwd)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(map(str, a))}\n{r.stdout[-800:]}{r.stderr[-2000:]}")
    return r


k = lambda *a, **kw: run("kubectl", *a, **kw)


def is_(what, got, want):
    global failed
    failed += got != want
    print("ok  " if got == want else "FAIL", what, "" if got == want else f": got {got!r}, want {want!r}", flush=True)


def until(what, fn, want, limit=30):
    t0 = time.time()
    while (got := fn()) != want and time.time() - t0 < limit:
        time.sleep(.1)
    is_(what, got, want)
    return time.time() - t0


def pods(ns, app):
    items = json.loads(k("-n", ns, "get", "pods", "-l", f"app={app}", "-o", "json").stdout)["items"]
    return {p["metadata"]["name"]: p["status"]["podIP"] for p in items if not p["metadata"].get("deletionTimestamp") and p["status"].get("podIP")}


def get(who, ip, path="/"):
    r = k("exec", who, "--", "curl", "-s", "-m", "5", "-w", "|%{http_code}", "-H", "Host: app.example.com", f"http://{ip}:8080{path}", check=False).stdout
    body, _, code = r.rpartition("|")
    return {"real": "app", "copy": "honeypot"}.get(body.strip(), code)


def main():
    for f in ("decoys", "elk", "ingress", "rules", "secops", "sentinel", "splunk", "tools", "wazuh"):
        shutil.copytree(kit / f, root / f)
    s = root / "sites/x"
    (s / "snapshot/files").mkdir(parents=True)
    (s / "site.toml").write_text(f'''name="x"\nhosts=["app.example.com"]\nbase_url="http://app.example.com"\n[proxy]\nclient_from_right=0
[scan]\nmode="divert"\nmissing=12\nblocked=5\n[ban]\nnever=["192.0.2.0/24"]\ndeployment="web"\ncontainer="nginx"\nservice_account="web"\nnamespace="{NS}"\nnginx_uid=101\n[honeypot]\nenabled=true\n''')
    (s / "paths.json").write_text('[{"path":"/","kind":"exact","from":"t"}]')
    (s / "headers.json").write_text('{"app.example.com":{"headers":{},"random_headers":[],"json_content_type":"application/json","missing_status":[404]}}')
    (s / "snapshot/pages.json").write_text('{"app.example.com":{"pages":{"/":{"status":200,"content_type":"text/plain","headers":{},"body":"copy"}},"missing":[]}}')
    run(sys.executable, str(root / "tools/build.py"), str(s))
    out = s / "out"
    for f in [*out.glob("ingress/**/*.yaml"), out / "decoys/kustomization.yaml"]:
        f.write_text(f.read_text().replace("REPLACE_REGISTRY", "localhost").replace("REPLACE_TAG", "kit-test"))
    print("images and cluster: some minutes", flush=True)
    run(ENGINE, "build", "-q", "-t", "localhost/ban:kit-test", str(out / "ingress"))
    run(ENGINE, "build", "-q", "-t", "localhost/web:kit-test", str(out / "decoys"))
    nginx = "docker.io/nginxinc/nginx-unprivileged:stable-alpine"
    run(ENGINE, "pull", "-q", nginx)
    node = os.environ.get("NODE_IMAGE")
    try:
        run("kind", "create", "cluster", "--name", CLUSTER, "--wait", "120s", *(["--image", node] if node else []))
        for i, img in enumerate(("localhost/ban:kit-test", "localhost/web:kit-test", nginx)):
            run(ENGINE, "save", "-o", str(root / f"i{i}.tar"), img)
            run("kind", "load", "image-archive", str(root / f"i{i}.tar"), "--name", CLUSTER)
        k("create", "namespace", NS)
        k("apply", "-f", str(out / "decoys/k8s/decoys.yaml"), check=False)      # the namespace first
        k("-n", "decoy-ns", "create", "secret", "generic", "decoy-seed", "--from-literal=seed=0123456789abcdef0123456789abcdef")
        k("apply", "-k", str(out / "decoys"))
        k("-n", "decoy-ns", "delete", "rs", "--all", check=False)
        (root / "nginx.conf").write_text("""pid /tmp/nginx.pid; worker_shutdown_timeout 10s; events {}
http { client_body_temp_path /tmp/a; proxy_temp_path /tmp/b; fastcgi_temp_path /tmp/c; uwsgi_temp_path /tmp/d; scgi_temp_path /tmp/e;
  include /etc/kit/ban-map.conf; server { listen 8080; include /etc/kit/ban-server.conf; include /etc/kit/decoy-locations.conf; include /etc/kit/scan-log.conf; access_log /dev/stdout;
    location / { proxy_pass http://127.0.0.1:8090; } location /none { proxy_pass http://127.0.0.1:8090; } location /waf { return 403; } location /login { proxy_pass http://127.0.0.1:8090; } }
  server { listen 127.0.0.1:8090; location / { return 200 "real"; } location /none { return 404; } location /login { return 401; } } }""")
        k("-n", NS, "create", "configmap", "kit", f"--from-file={root}/nginx.conf", *[f"--from-file={out}/ingress/{f}" for f in ("ban-map.conf", "ban-server.conf", "decoy-locations.conf", "scan-log.conf")])
        k("-n", NS, "create", "serviceaccount", "web")
        k("apply", "-f", "-", stdin=f"""
apiVersion: apps/v1
kind: Deployment
metadata: {{name: web, namespace: {NS}}}
spec:
  replicas: 2
  selector: {{matchLabels: {{app: web}}}}
  template:
    metadata: {{labels: {{app: web}}}}
    spec:
      serviceAccountName: web
      containers:
        - name: nginx
          image: {nginx}
          imagePullPolicy: Never
          command: [nginx, -c, /etc/kit/nginx.conf, -g, "daemon off;"]
          volumeMounts: [{{name: kit, mountPath: /etc/kit}}]
      volumes: [{{name: kit, configMap: {{name: kit}}}}]
""")
        k("apply", "-k", str(out / "ingress"))
        k("-n", "decoy-ns", "rollout", "status", "deploy/decoy-svc", "--timeout=120s")
        fake = k("-n", "decoy-ns", "exec", "deploy/decoy-svc", "--", "/web", "-config", "/etc/web/decoys.json", "-secrets").stdout
        k("-n", NS, "create", "secret", "generic", "fake-secrets", "--from-file=list.conf=/dev/stdin", stdin=fake)
        k("-n", NS, "patch", "deploy", "web", "--patch-file", str(out / "ingress/k8s/nginx-sidecar.yaml"))
        for n in ("attacker", "victim", "other"):
            k("run", n, f"--image={nginx}", "--image-pull-policy=Never", "--command", "--", "sleep", "3600")
        k("-n", "decoy-ns", "rollout", "status", "deploy/decoy-svc", "--timeout=120s")
        k("-n", NS, "rollout", "status", "deploy/ban-controller", "--timeout=120s")
        k("-n", NS, "rollout", "status", "deploy/web", "--timeout=120s")
        k("wait", "--for=condition=Ready", "pod/attacker", "pod/victim", "pod/other", "--timeout=60s")
        time.sleep(5)

        ip = lambda n: k("get", "pod", n, "-o", "jsonpath={.status.podIP}").stdout
        att, web = ip("attacker"), list(pods(NS, "web").values())
        every = lambda who: sorted({get(who, w) for w in pods(NS, "web").values()})
        ban = lambda *a: k("-n", NS, "exec", "deploy/ban-controller", "--", "ban.py", *a, check=False)
        is_("two nginx, the application answers", (len(web), every("attacker")), (2, ["app"]))
        is_("the decoy answers", get("attacker", web[0], "/example-decoy/settings.txt"), "200")
        t = until("one touch on one nginx: diverted on both", lambda: every("attacker"), ["honeypot"])
        print(f"     in {t:.1f} s")
        is_("the others stay in the application", every("victim"), ["app"])
        is_("ban.py list", [l.split("\t")[0::2] for l in ban("list").stdout.splitlines()], [[f"{att}/32", "honeypot"]])

        k("apply", "-k", str(out / "ingress"))
        is_("applying the files again keeps the list", att in ban("list").stdout, True)
        k("-n", NS, "scale", "deploy/web", "--replicas=3"); k("-n", NS, "rollout", "status", "deploy/web", "--timeout=60s")
        is_("a new nginx has the list from the start", (len(pods(NS, "web")), every("attacker")), (3, ["honeypot"]))

        is_("an analyst lets the client go", ban("remove", att).stdout.strip(), "changed")
        until("back in the application", lambda: every("attacker"), ["app"])
        k("-n", NS, "delete", "pod", "-l", "app=ban-controller"); k("-n", NS, "rollout", "status", "deploy/ban-controller", "--timeout=60s"); time.sleep(8)
        is_("a new controller reads the old log, and does not divert again", every("attacker"), ["app"])
        is_("a protected address is refused", (ban("add", "192.0.2.9", "--reason", "t").returncode, "allowlist" in ban("add", "192.0.2.9", "--reason", "t").stderr), (1, True))
        ban("add", ip("other"), "--reason", "case 1")
        until("a ban by hand", lambda: every("other"), ["429"])
        ban("remove", ip("other"))

        ban("divert", att, "--hours", "0.004", "--then-ban", "1", "--reason", "short")
        k("-n", NS, "scale", "deploy/ban-controller", "--replicas=0")
        t = until("the controller stops at once", lambda: len(json.loads(k("-n", NS, "get", "pods", "-l", "app=ban-controller", "-o", "json").stdout)["items"]), 0, 60)
        is_("  within ten seconds", t < 10, True)
        until("with the controller down, the visit still ends in a ban", lambda: every("attacker"), ["429"], 40)
        get("other", web[0], "/example-decoy/users.txt")                      # nobody is reading now
        time.sleep(3)
        is_("with the controller down nobody new is diverted", every("other"), ["app"])
        k("-n", NS, "scale", "deploy/ban-controller", "--replicas=1")
        until("the controller comes back and recovers that touch", lambda: every("other"), ["honeypot"], 60)

        token = re.search(r'"~([0-9a-f]{32})', fake)[1]
        oth, vic = ip("other"), ip("victim")
        free = lambda who, addr: (ban("remove", addr), until(f"  {who} is back in the application", lambda: every(who), ["app"]))
        send = lambda who, w, *a: k("exec", who, "--", "sh", "-c", " ".join(a).replace("URL", f"http://{w}:8080") , check=False).stdout
        C = "curl -s -o /dev/null -w '%{http_code} ' -H 'Host: app.example.com'"
        web = list(pods(NS, "web").values())
        free("other", oth)
        is_("a wrong password: nothing happens", (send("other", web[0], C, "-d user=a -d password=REAL URL/login").strip(), time.sleep(2), every("other")), ("401", None, ["app"]))
        is_("a fake secret as password: the application answers once", send("other", web[0], C, f"-d user=a -d password={token} URL/login").strip(), "401")
        t = until("  then diverted on every nginx", lambda: every("other"), ["honeypot"]); print(f"     in {t:.1f} s")
        free("other", oth)
        for w in web[:2]:
            send("other", w, "for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do", C, "URL/none/logo.png?$i; done")
        time.sleep(2)
        is_("one missing file, many times: not a scan", every("other"), ["app"])
        for j, w in enumerate(web[:2]):                      # six on each nginx: only together they are twelve
            send("other", w, "for i in 1 2 3 4 5 6; do", C, f"URL/none/{j}-$i; done")
        until("a scan spread over two nginx is seen as one", lambda: every("other"), ["honeypot"])
        free("other", oth)
        send("other", web[0], "for i in 1 2 3 4 5; do", C, "URL/waf; done")
        until("many refusals of the WAF", lambda: every("other"), ["honeypot"])
        is_("the ordinary client is untouched", every("victim"), ["app"])
        text = k("-n", NS, "logs", "deploy/ban-controller").stdout
        is_("the reasons are in the log, without the secret", (["fake secret in a body" in text, "missing paths" in text, "refused by the WAF" in text], token in text), ([True] * 3, False))

        evil = json.dumps({"data": {"bans.json": json.dumps({"1.1.1.1 1; } server { listen 9; } geo $x {": {"until": 9e9, "reason": "x"}})}})
        keep = k("-n", NS, "get", "cm", "client-bans", "-o", "json").stdout
        k("-n", NS, "patch", "cm", "client-bans", "-p", evil); time.sleep(3)
        pod = next(iter(pods(NS, "web")))
        is_("a bad list does not reach nginx", ("listen 9" in k("-n", NS, "exec", pod, "-c", "nginx", "--", "cat", "/etc/nginx/bans/banned.conf").stdout, every("other")), (False, ["honeypot"]))
        k("-n", NS, "patch", "cm", "client-bans", "-p", json.dumps({"data": json.loads(keep)["data"]}))

        can = lambda sa, *a: k("auth", "can-i", *a, f"--as=system:serviceaccount:{NS}:{sa}", check=False).stdout.strip()
        is_("rights: only what is needed", [can("ban-controller", "update", "configmap/client-bans", "-n", NS), can("ban-controller", "update", "configmap/kit", "-n", NS), can("ban-controller", "get", "secrets", "-n", "decoy-ns"),
             can("ban-controller", "create", "pods/exec", "-n", NS), can("web", "update", "configmap/client-bans", "-n", NS), can("web", "get", "configmap/client-bans", "-n", NS)], ["yes", "no", "no", "no", "no", "yes"])
        log = k("-n", NS, "logs", "deploy/ban-controller").stdout
        is_("the controller writes one JSON line for each change", {json.loads(l)["message"] for l in log.splitlines()} >= {"client_diverted", "decoy_found"}, True)
        r = run(ENGINE, "run", "--rm", "-e", "BAN_CONFIGMAP=a/b", "--tmpfs", "/etc/nginx/bans:mode=1777", "--entrypoint", "sh", "localhost/ban:kit-test", "-c", "ban.py agent --once; echo end $?; ls -l /etc/nginx/bans/banned.conf")
        is_("without the API nginx can still start", ("end 0" in r.stdout, "banned.conf" in r.stdout), (True, True))
        for app in ("web", "ban-controller"):
            for p in json.loads(k("-n", NS, "get", "pods", "-l", f"app={app}", "-o", "json").stdout)["items"]:
                n = sum(c["restartCount"] for c in p["status"]["containerStatuses"])
                if n:
                    is_(f"restarts of {p['metadata']['name']}", n, 0)
        print(log.strip()[-700:])
    finally:
        if "--keep" not in sys.argv:
            run("kind", "delete", "cluster", "--name", CLUSTER, check=False)
            shutil.rmtree(root, ignore_errors=True)
        else:
            print("KUBECONFIG=" + env["KUBECONFIG"])
    print("all ok" if not failed else f"{failed} FAILED")
    return bool(failed)


if __name__ == "__main__":
    sys.exit(main())
