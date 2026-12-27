#!/usr/bin/env python3
"""Keep the nginx ban list. Every ban expires; allowlisted networks and your own proxies are never banned.

  ban.py add 203.0.113.9 --hours 12 --reason "decoy settings, case 123"
  ban.py divert 203.0.113.9 --hours 1 --then-ban 12 --reason "decoy settings"     # to the honeypot, then the ban
  ban.py remove 203.0.113.9
  ban.py list
  ban.py render          # drop expired entries

One server: the list is in --dir. Run `nginx -t && nginx -s reload` after a change ("changed" printed), or leave this on:
  tail -F decoy.log | ban.py watch --reload "nginx -s reload"        # diverts every client that touches a decoy, within a second

Kubernetes: the list is in a ConfigMap, --kube NAMESPACE/NAME or BAN_CONFIGMAP. See ingress/k8s/.
  kubectl -n ingress-nginx exec deploy/ban-controller -- ban.py add 203.0.113.9 --reason "case 123"      # the analyst
  ban.py controller      # one pod: reads the logs of the decoys and changes the list
  ban.py agent           # next to each nginx: writes the list to a file and reloads nginx

With --listen, watch and controller also get what scan-log.conf of nginx sends: fake secrets and decoy accounts in a body (always
diverted), and scans: many missing paths, many refusals of the WAF, or many different pages in a few seconds, from one client.
--scan observe only writes "would_divert". The pages have a mode of their own, --fast-mode: a crawler or an office can match.

Many people can share one address (an office, a mobile network). A scan moves only the client with that address AND that print: a number
from 1 to 256 that nginx makes from the User-Agent, or from the TLS print that your load balancer sends (ban-map.conf). It is written
203.0.113.9#17. Too much from several prints of one address, --whole-ip, or a sure sign (decoy, fake secret, decoy account): the whole address.

--dir needs allowlist.txt and proxies.txt (from tools/build.py). Banning a proxy would ban all its users.
"""
import argparse
import fcntl
import ipaddress
import json
import os
import queue
import re
import shlex
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections import OrderedDict
from datetime import datetime
from pathlib import Path

MAX_HOURS = 24 * 7
MAX_ENTRIES = 4000        # a ConfigMap holds 1 MiB
PRINTS = 256              # as split_clients in ban-map.conf
MAX_AGE = 600             # a restart reads old log lines again: older touches are history
iso = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


# ---- the list: {network or network#print: {"until", "reason", "then_ban" (in the honeypot now) or "removed"}} ----
def network(text):
    net = ipaddress.ip_network(text.strip(), strict=False)
    if net.prefixlen < (24 if net.version == 4 else 48):
        raise ValueError(f"{net} is too wide: at most a /24 (IPv4) or a /48 (IPv6)")
    return net


def split(text):
    """"203.0.113.9#17" -> (network, "17"); without a print, ""."""
    net, sep, pr = str(text).strip().partition("#")
    if sep and not (re.fullmatch(r"[1-9][0-9]{0,2}", pr) and int(pr) <= PRINTS):
        raise ValueError(f"the print after # is a number from 1 to {PRINTS}")
    return network(net), pr


def join(net, pr):
    return f"{net}#{pr}" if pr else str(net)


def overlaps(net, nets):
    return [str(n) for n in nets if n.version == net.version and n.overlaps(net)]


def lists(folder):
    def read(name):
        # A missing file stops the command: silence here would ban your own monitoring, or the load balancer.
        lines = (l.split("#")[0].strip() for l in (Path(folder) / name).read_text().splitlines())
        return [ipaddress.ip_network(l, strict=False) for l in lines if l]
    return {"the allowlist": read("allowlist.txt"), "a proxy, and its users with it": read("proxies.txt")}


def mode(v):
    return "removed" if "removed" in v else "honeypot" if "then_ban" in v else "ban"


def expire(bans, never, now):
    out = {}
    for k, v in sorted(bans.items()):
        v = dict(v)
        if v["until"] <= now and v.get("then_ban"):
            v["until"] += v.pop("then_ban") * 3600
        if v["until"] > now and not overlaps(split(k)[0], never):
            out[k] = v
    return out


def covered(bans, net, pr, now, touched=None):
    """Nothing to do for this client? A second touch must not make the visit longer, nor turn a ban into a visit."""
    for k, v in bans.items():
        n, p = split(k)
        # What holds for the whole address holds for each print; what holds for one print says nothing about the address.
        if n.version == net.version and net.subnet_of(n) and p in ("", pr):
            if mode(v) == "removed":
                if touched is not None and touched <= v["removed"]:
                    return True       # an analyst let this client go after that touch
            elif v["until"] + v.get("then_ban", 0) * 3600 > now:
                return True
    return False


def change(bans, args, never, now):
    """The list after one command."""
    bans = expire(bans, sum(never.values(), []), now)
    if args.cmd in ("add", "divert"):
        net, pr = split(args.net)
        if not 0 < args.hours <= MAX_HOURS:
            raise ValueError(f"--hours must be above 0 and at most {MAX_HOURS}")
        for what, nets in never.items():
            if overlaps(net, nets):
                raise ValueError(f"{net} overlaps {what}: {', '.join(overlaps(net, nets))}")
        new = {"until": now + args.hours * 3600, "reason": args.reason[:200]}
        if args.cmd == "divert":
            if not 0 <= args.then_ban <= MAX_HOURS:
                raise ValueError(f"--then-ban must be between 0 and {MAX_HOURS}")
            new["then_ban"] = args.then_ban
        if getattr(args, "auto", False) or args.cmd == "divert":
            if covered(bans, net, pr, now, getattr(args, "touched", None)):
                return bans
        if not pr:                       # the whole address: its single prints add nothing
            bans = {k: v for k, v in bans.items() if not (split(k)[1] and split(k)[0] == net)}
        if len(bans) >= MAX_ENTRIES and join(net, pr) not in bans:
            raise ValueError(f"the list is full ({MAX_ENTRIES}): this looks like an attack from many addresses, use the cloud WAF")
        bans[join(net, pr)] = new
    elif args.cmd == "remove":
        net, pr = split(args.net)
        # Without a print, everybody with that address goes free.
        mine = [k for k in bans if (split(k)[0] == net and (not pr or split(k)[1] == pr)) and mode(bans[k]) != "removed"]
        if not mine:
            raise ValueError(f"{args.net} is not banned")
        for k in mine:
            del bans[k]
        # Remembered for a while, or the old log lines would bring the client back.
        bans[join(net, pr)] = {"until": now + 2 * MAX_AGE, "removed": now, "reason": "removed by hand"}
    return dict(sorted(bans.items()))


def render(bans):
    """For the geo{} block of nginx: "NET 2;" for a whole address, "NET p,17=2,45=1,;" for some of its prints.
    Every key passes through split(): nothing else gets into the configuration."""
    whole, prints = {}, {}
    for k, v in bans.items():
        if mode(v) != "removed":
            net, pr = split(k)
            state = 2 if mode(v) == "honeypot" else 1
            if pr:
                prints.setdefault(net, {})[int(pr)] = state
            else:
                whole[net] = state
    # geo takes the narrowest network: one print inside a banned network would open the door to all the others.
    lines = {n: f"{s}" for n, s in whole.items()}
    lines.update({n: "p," + "".join(f"{p}={s}," for p, s in sorted(ps.items())) for n, ps in prints.items() if not any(n.version == w.version and n.subnet_of(w) for w in whole)})
    return "".join(f"{n} {s};\n" for n, s in sorted(lines.items(), key=lambda x: str(x[0])))


def write(path, text):
    path = Path(path)
    if path.exists() and path.read_text() == text:
        return False
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
    return True


class Files:
    """The list of one server."""
    def __init__(self, folder):
        self.dir = Path(folder)

    def update(self, args, now):
        with open(self.dir / ".lock", "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            state = self.dir / "bans.json"
            bans = change(json.loads(state.read_text()) if state.exists() else {}, args, lists(self.dir), now)
            if args.cmd != "list":
                write(state, json.dumps(bans, indent=2) + "\n")
                return bans, write(self.dir / "banned.conf", render(bans))
            return bans, False


# ---- the log of the decoys ----
def touch(line, now):
    """(network, reason, time) of a real touch, else None."""
    try:
        e = json.loads(line[line.index("{"):])
        # "peer" is not a client that came through nginx: it could be nginx itself.
        if e.get("message") != "decoy_touch" or not (e.get("decoy_id") or e.get("honeytoken")) or e.get("client_ip_source") != "xff":
            return None
        ip = ipaddress.ip_address(e["client_ip"])
        at = datetime.fromisoformat(e["time"]).timestamp() if "time" in e else now
    except (ValueError, KeyError, TypeError, AttributeError):
        return None
    if now - at > MAX_AGE:
        return None
    return client(ip), f"fake secret {str(e['honeytoken'])[:60]}" if e.get("honeytoken") else f"decoy {str(e['decoy_id'])[:60]}", at


def client(ip):
    # One IPv6 customer has a whole /64.
    return str(ipaddress.ip_network((ip, 32 if ip.version == 4 else 64), strict=False))


# ---- what nginx sends: scans, and fake secrets or decoy accounts in a body ----
ASSET = re.compile(r"\.(js|mjs|css|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|map|mp4|webm|pdf)$", re.I)      # as $page_asset in ban-map.conf
SURE = {"secret": "fake secret in a body", "account": "decoy account in a login"}      # nobody has these by chance
WHAT = {"missing": "missing paths", "blocked": "requests refused by the WAF", "page": "different pages"}


class Scan:
    """Counts for each client. All in memory and with a limit: a restart starts again from zero."""
    CLIENTS = 20000

    def __init__(self, mode, missing, missing_window, blocked, blocked_window, fast=0, fast_window=10, fast_mode="observe", by="print", whole_ip=3):
        self.by, self.whole = by, whole_ip
        self.limits = {"missing": (missing, missing_window), "blocked": (blocked, blocked_window), "page": (fast, fast_window)}
        self.modes = {"missing": mode, "blocked": mode, "page": "off" if mode == "off" or fast <= 0 else fast_mode}
        self.seen = {k: OrderedDict() for k in self.limits}       # one list each: many visitors must not push the scanners out
        self.told = OrderedDict()

    def hit(self, line, now):
        """(network, reason, act now?) when a client is over a limit, else None."""
        try:
            kind, ip, path = line[line.index("kit-scan ") + 9:].split(" ", 2)
            ip, _, pr = ip.partition("#")                   # an nginx with the old files sends no print
            net = client(ipaddress.ip_address(ip))
            who = join(*split(join(net, pr if self.by == "print" else "")))
        except ValueError:
            return None
        if kind in SURE:
            return net, SURE[kind], True
        path = path.split("?")[0].strip()[:200]
        # A missing or refused path is also a path that this client asked for.
        kinds = [kind] if kind == "page" or ASSET.search(path) else [kind, "page"]
        hits = [h for k in kinds if (h := self.count(k, who, path, now))]
        # Who changes the User-Agent at each request has many prints: then all of them together count, with a higher limit.
        if who != net and self.whole:
            hits = [h for k in kinds if (h := self.count(k, net, path, now, self.whole))] + hits
        return max(hits, key=lambda h: h[2], default=None)       # the first of the equals: the whole address

    def count(self, kind, net, path, now, times=1):
        mode = self.modes.get(kind, "off")
        if mode == "off":
            return None
        limit, window = self.limits[kind]
        limit *= times
        seen = self.seen[kind]
        mine = seen.setdefault(net, OrderedDict())
        seen.move_to_end(net)
        if len(seen) > self.CLIENTS:
            seen.popitem(last=False)
        # The same path again and again is a broken link or a refresh, not a scan. Every refusal of the WAF counts.
        key = object() if kind == "blocked" else path
        mine[key] = now
        mine.move_to_end(key)
        while next(iter(mine.values())) <= now - window:
            mine.popitem(last=False)
        if len(mine) < limit:
            return None
        del seen[net]
        reason = f"scan: {limit} {WHAT[kind]} within {window} s" + (", from several clients of this address" if times > 1 else "")
        if mode == "observe":
            if now - self.told.get((net, kind), -1e9) < 3600:
                return None                  # once an hour is enough
            self.told[net, kind] = now
            self.told.move_to_end((net, kind))
            if len(self.told) > self.CLIENTS:
                self.told.popitem(last=False)
        return net, reason, mode == "divert"


def listen(address, lines):
    """UDP from nginx into the queue. A full queue drops: it must never slow the site down."""
    host, _, port = address.rpartition(":")
    s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((host.strip("[]"), int(port)))
    def read():
        while True:
            text = s.recv(65535).decode("utf-8", "replace")
            try:
                lines.put_nowait(("scan", text))
            except queue.Full:
                pass
    threading.Thread(target=read, daemon=True).start()


def follow(lines, store, args, done, idle=lambda: None, wait=5):
    """lines: a queue of log lines, None = the end. One touch is enough: nothing links to the decoys."""
    last = 0
    scan = Scan(args.scan, args.missing, args.missing_window, args.blocked, args.blocked_window, args.fast, args.fast_window, args.fast_mode, args.scan_by, args.whole_ip)
    if args.listen:
        listen(args.listen, lines)
    def run(**kw):
        try:
            done(*store.update(argparse.Namespace(**kw), time.time()))
        except (ValueError, OSError) as e:
            say("ERROR", "refused", client=kw.get("net"), why=str(e))
    while True:
        if time.time() - last > 30:
            run(cmd="render")
            last = time.time()
        idle()
        try:
            line = lines.get(timeout=wait)
        except queue.Empty:
            continue
        if line is None:
            return 0
        if isinstance(line, tuple):
            hit = scan.hit(line[1], time.time())
            if hit and not hit[2]:
                try:
                    safe = any(overlaps(split(hit[0])[0], nets) for nets in lists(store.dir).values())
                except (OSError, ValueError):
                    safe = False
                if not safe:
                    say("NOTICE", "would_divert", **who(hit[0]), reason=hit[1])
                continue
            hit = hit and (*hit[:2], time.time())
        else:
            hit = touch(line, time.time())
        if hit:
            net, reason, at = hit
            if args.hours:
                run(cmd="divert", net=net, hours=args.hours, then_ban=args.then_ban, reason=reason, touched=at)
            else:
                run(cmd="add", net=net, hours=args.then_ban, reason=reason, touched=at, auto=True)


def say(severity, message, **kw):
    print(json.dumps({"severity": severity, "message": message, "time": iso(time.time()), **kw}), flush=True)


def who(k):
    """For the log: the address alone in "client", so that a SIEM can compare it, and the print next to it."""
    net, pr = split(k)
    return {"client": str(net), **({"print": int(pr)} if pr else {})}


def say_changes(old, new):
    """One JSON line for each change, whoever made it: the SIEM reads these."""
    words = {"honeypot": "client_diverted", "ban": "client_banned", "removed": "client_released"}
    for k in sorted({*old, *new}):
        a, b = old.get(k), new.get(k)
        if b and (not a or (mode(a), a["until"]) != (mode(b), b["until"])):   # released and diverted again between two looks: said too
            say("WARNING", words[mode(b)], **who(k), until=iso(b["until"]), reason=b["reason"])
        elif a and not b and mode(a) != "removed":
            net, pr = split(k)
            if not (pr and str(net) in new):       # the whole address has a line of its own
                say("INFO", "client_released", **who(k), reason="expired")


def watch(args, store):
    q, state = queue.Queue(20000), {"bans": {}, "reload": False}
    def read():
        for l in sys.stdin:
            q.put(l)
        q.put(None)
    threading.Thread(target=read, daemon=True).start()
    def done(bans, changed):
        say_changes(state["bans"], bans)
        state["bans"] = bans
        state["reload"] |= changed
        reload()
    def reload():
        # Until nginx takes it, the new list does nothing: a failed reload is tried again.
        if state["reload"]:
            r = subprocess.run(shlex.split(args.reload), capture_output=True, text=True)
            state["reload"] = r.returncode != 0
            if r.returncode:
                say("ERROR", "reload_failed", why=r.stderr.strip()[-300:])
    return follow(q, store, args, done, idle=reload, wait=1)


def main(argv=None, now=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dir", default=os.environ.get("BAN_DIR", "/etc/nginx/bans"))
    p.add_argument("--kube", default=os.environ.get("BAN_CONFIGMAP"), metavar="NAMESPACE/NAME")
    sub = p.add_subparsers(dest="cmd", required=True)
    cmds = {n: sub.add_parser(n) for n in ("add", "divert", "remove", "render", "list", "watch", "controller", "agent")}
    for n in ("add", "divert", "remove"):
        cmds[n].add_argument("net")
    for n in ("add", "divert"):
        cmds[n].add_argument("--reason", required=True)
    cmds["add"].add_argument("--hours", type=float, default=12)
    for n in ("divert", "watch", "controller"):
        cmds[n].add_argument("--hours", type=float, default=1, help="in the honeypot" + ("" if n == "divert" else ", 0 = ban at once"))
        cmds[n].add_argument("--then-ban", type=float, default=12)
    for n in ("watch", "controller"):
        c = cmds[n]
        c.add_argument("--listen", metavar="HOST:PORT", help="UDP, for scan-log.conf of nginx. Only nginx should reach it: whoever writes here can have a client diverted")
        c.add_argument("--scan", choices=("off", "observe", "divert"), default="observe", help="for scans; fake secrets and decoy accounts always divert")
        c.add_argument("--missing", type=int, default=100, help="different missing paths from one client")
        c.add_argument("--missing-window", type=int, default=3600, metavar="SECONDS")
        c.add_argument("--blocked", type=int, default=30, help="requests of one client refused by the WAF in nginx")
        c.add_argument("--blocked-window", type=int, default=600, metavar="SECONDS")
        c.add_argument("--scan-by", choices=("print", "ip"), default="print", help="who a scan moves: the address with its print, or the whole address")
        c.add_argument("--whole-ip", type=int, default=3, metavar="TIMES", help="the whole address when all its prints together reach the limits this many times over; 0 = never")
        c.add_argument("--fast", type=int, default=60, help="different pages from one client in a few seconds, found or not; 0 = off")
        c.add_argument("--fast-window", type=int, default=10, metavar="SECONDS")
        c.add_argument("--fast-mode", choices=("off", "observe", "divert"), default="observe", help="for --fast only")
    cmds["watch"].add_argument("--reload", required=True)
    cmds["controller"].add_argument("--decoys", default="decoy-ns/app=decoy-svc", metavar="NAMESPACE/LABEL=VALUE")
    cmds["agent"].add_argument("--once", action="store_true", help="write the file and end: before nginx starts")
    args = p.parse_args(argv)
    if args.kube or args.cmd in ("controller", "agent"):
        import kube
        import signal
        # Process 1 of a container ignores SIGTERM unless told: each restart would take 30 seconds.
        signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
        if not args.kube:
            p.error("--kube is missing")
        if args.cmd == "agent":
            return kube.agent(args)
        store = kube.ConfigMap(args.kube, args.dir)
        if args.cmd == "controller":
            return kube.controller(args, store)
    else:
        store = Files(args.dir)
    if args.cmd == "watch":
        return watch(args, store)
    try:
        bans, changed = store.update(args, time.time() if now is None else now)
    except (ValueError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    if args.cmd == "list":
        for k, v in bans.items():
            if mode(v) != "removed":
                print(k, iso(v["until"]), mode(v), v["reason"], sep="\t")
    else:
        print("changed" if changed else "unchanged")
    return 0


if __name__ == "__main__":
    sys.exit(main())
