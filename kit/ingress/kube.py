"""ban.py in Kubernetes. The controller is the only one that reads the decoys; each nginx has an agent.

  decoy pods --log--> controller --> ConfigMap --watch--> agent in every nginx pod --> banned.conf, SIGHUP to nginx

A ConfigMap mounted as a file can take a minute to change, so the agent watches the API instead.
"""
import json
import os
import queue
import signal
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import ban

SA = Path("/var/run/secrets/kubernetes.io/serviceaccount")
ALIVE = Path("/tmp/alive")


def call(method, path, body=None, timeout=15, **query):
    host, port = os.environ["KUBERNETES_SERVICE_HOST"], os.environ.get("KUBERNETES_SERVICE_PORT", "443")
    ctx = ssl.create_default_context(cafile=SA / "ca.crt")
    # Python 3.13 also refuses cluster CAs without some optional extensions. The chain and the name are still verified.
    ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    op = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))
    r = urllib.request.Request(f"https://{'[' + host + ']' if ':' in host else host}:{port}{path}" + ("?" + urllib.parse.urlencode(query) if query else ""),
                               json.dumps(body).encode() if body is not None else None, method=method,
                               headers={"Authorization": "Bearer " + (SA / "token").read_text().strip(), "Content-Type": "application/json"})   # the token rotates: read each time
    return op.open(r, timeout=timeout)


def bans_of(cm):
    return json.loads((cm.get("data") or {}).get("bans.json") or "{}")


class ConfigMap:
    def __init__(self, name, folder):
        ns, _, n = name.partition("/")
        self.path, self.dir = f"/api/v1/namespaces/{ns}/configmaps/{n}", folder

    def update(self, args, now):
        # The controller and an analyst can write at the same time: the one with the old version tries again.
        for _ in range(8):
            with call("GET", self.path) as f:
                cm = json.load(f)
            old = bans_of(cm)
            new = ban.change(old, args, ban.lists(self.dir), now)
            if args.cmd == "list" or new == old:
                return new, False
            cm["data"] = {**(cm.get("data") or {}), "bans.json": json.dumps(new)}
            try:
                call("PUT", self.path, cm).close()
                return new, True
            except urllib.error.HTTPError as e:
                if e.code != 409:
                    raise
                time.sleep(.05)
        raise OSError("the ConfigMap keeps changing")


# ---- one pod: from the logs of the decoys to the list ----
def controller(args, store):
    ns, _, label = args.decoys.partition("/")
    lines, state, active = queue.Queue(maxsize=20000), {"bans": None}, set()

    def tail(pod):
        since = ban.iso(time.time() - ban.MAX_AGE)
        while True:
            try:
                with call("GET", f"/api/v1/namespaces/{ns}/pods/{pod}/log", timeout=600, follow="true", timestamps="true", sinceTime=since) as f:
                    for raw in f:
                        at, _, line = raw.decode("utf-8", "replace").partition(" ")
                        since = at[:19] + "Z"
                        lines.put(line)
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    break
                ban.say("ERROR", "decoy_log", pod=pod, why=str(e))
            except (OSError, ValueError) as e:
                if "timed out" not in str(e):
                    ban.say("ERROR", "decoy_log", pod=pod, why=str(e))
            time.sleep(1)
        active.discard(pod)

    def pods():
        silent = False
        while True:
            try:
                with call("GET", f"/api/v1/namespaces/{ns}/pods", labelSelector=label) as f:
                    up = [p["metadata"]["name"] for p in json.load(f)["items"] if p["status"].get("phase") == "Running"]
                for p in up:
                    if p not in active:
                        active.add(p)
                        threading.Thread(target=tail, args=(p,), daemon=True).start()
                        ban.say("INFO", "decoy_found", pod=p)
                if not up and not silent:
                    ban.say("ERROR", "no_decoys", why=f"no running pod for {args.decoys}: nobody will be diverted")
                silent = not up
            except (OSError, ValueError, KeyError) as e:
                ban.say("ERROR", "decoy_list", why=str(e))
            time.sleep(3)

    def done(bans, _):
        if state["bans"] is not None:
            ban.say_changes(state["bans"], bans)
        state["bans"] = bans

    threading.Thread(target=pods, daemon=True).start()
    return ban.follow(lines, store, args, done, idle=ALIVE.touch)


# ---- next to each nginx: from the list to the file ----
def nginx_master():
    for p in Path("/proc").glob("[0-9]*/cmdline"):
        try:
            if p.read_bytes().startswith(b"nginx: master process"):
                return int(p.parent.name)
        except OSError:
            pass
    return None


def agent(args):
    ns, _, name = args.kube.partition("/")
    base, target = f"/api/v1/namespaces/{ns}/configmaps", Path(args.dir) / "banned.conf"
    state, wake = {"bans": None}, threading.Event()

    def get():
        with call("GET", f"{base}/{name}") as f:
            cm = json.load(f)
        state["bans"] = bans_of(cm)
        wake.set()
        return cm["metadata"]["resourceVersion"]

    def put():
        # Here too the time runs: visits and bans end even when the controller is down.
        return ban.write(target, ban.render(ban.expire(state["bans"], [], time.time())))

    if args.once:
        for _ in range(5):
            try:
                get(); put()
                return 0
            except (OSError, ValueError, KeyError) as e:
                ban.say("ERROR", "agent", why=str(e))
                time.sleep(1)
        # The site must start even without the API: an empty list, until the agent gets the real one.
        if not target.exists():
            ban.write(target, "")
        return 0

    def watching():
        while True:
            try:
                version = get()
                with call("GET", base, timeout=330, watch="true", fieldSelector=f"metadata.name={name}", resourceVersion=version, timeoutSeconds=300) as f:
                    for raw in f:
                        e = json.loads(raw)
                        if e["type"] == "MODIFIED" or e["type"] == "ADDED":
                            state["bans"] = bans_of(e["object"])
                            wake.set()
                        else:
                            break        # deleted, or an expired version: ask again. The last list stays in force
            except (OSError, ValueError, KeyError) as e:
                ban.say("ERROR", "agent", why=str(e))
                time.sleep(2)

    threading.Thread(target=watching, daemon=True).start()
    dirty = False
    while True:
        wake.wait(5)
        wake.clear()
        ALIVE.touch()
        if state["bans"] is None:
            continue
        try:
            dirty = put() or dirty
        except (ValueError, OSError, KeyError, TypeError, AttributeError) as e:
            ban.say("ERROR", "bad_list", why=str(e))      # the last good file stays
            continue
        pid = nginx_master() if dirty else None
        if pid:
            os.kill(pid, signal.SIGHUP)
            dirty = False
            ban.say("INFO", "nginx_reloaded", entries=target.read_text().count("\n"))
            time.sleep(1)                # many changes together make one reload
