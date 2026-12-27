#!/usr/bin/env python3
"""Learn the real response headers of an application, for the decoys, and how it answers an unknown path.

  headers.py sites/NAME [--host H] [--path /a --path /b] [--resolve IP:PORT]    ask the application (GET, 2 requests a second)
  headers.py sites/NAME --har capture.har                                       read a browser capture: nothing is sent

Writes sites/NAME/headers.json (one entry per host). It asks only the hosts of site.toml and follows no redirect, except to the same path with a final slash.
Without --path it takes pages of paths.json without parameters: static files and "/" first, nothing that looks like an action.
Cookies are never saved. Run it from outside, through the CDN and the WAF: they add headers too.
"""
import argparse, http.client, json, re, secrets, ssl, sys, time
from urllib.parse import urlsplit
from site_ import Site

HOP = {"date", "content-length", "connection", "keep-alive", "transfer-encoding", "content-encoding", "content-type", "etag", "last-modified",
       "age", "expires", "set-cookie", "accept-ranges", "location", "cache-control", "alt-svc", "via"}
ACTION = re.compile(r"delete|remove|reset|logout|signout|destroy|purge|stop|start|restart|run|send|export|download", re.I)
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0 Safari/537.36"


def ask(base, host, path, resolve):
    return fetch(base, host, path, resolve, 200_000)[:2]


def fetch(base, host, path, resolve, limit):
    u = urlsplit(base)
    addr, _, port = (resolve or "").rpartition(":")
    addr, port = addr or host, int(port or u.port or (443 if u.scheme == "https" else 80))
    if u.scheme == "https":
        c = http.client.HTTPSConnection(host, port, timeout=15, context=ssl.create_default_context())
        if resolve:
            import socket
            c._create_connection = lambda a, *k, **kw: socket.create_connection((addr, port), *k, **kw)
    else:
        c = http.client.HTTPConnection(addr, port, timeout=15)
    c.request("GET", path, headers={"Host": host if not u.port or resolve else f"{host}:{u.port}", "User-Agent": UA, "Accept": "*/*"})
    r = c.getresponse()
    body = r.read(limit)
    out = r.status, [(k, v) for k, v in r.getheaders()], body
    c.close()
    return out


def summarize(answers):
    """answers: [(path, status, headers)] of one host."""
    good = [(p, h) for p, s, h in answers if 200 <= s < 300]
    if len({p for p, _ in good}) < 3:
        return None
    seen, spelled = {}, {}
    for _, hs in good:
        for k, v in dict((k.lower(), v) for k, v in hs).items():
            seen.setdefault(k, []).append(v)
        for k, _ in hs:
            spelled.setdefault(k.lower(), k)
    fixed, random_, notes = {}, [], []
    for k, vals in sorted(seen.items()):
        name = "-".join(w.capitalize() for w in k.split("-")) if spelled[k].islower() else spelled[k]
        share = len(vals) / len(good)
        if k == "etag" and share > .8:
            notes.append("the application sends ETag: the decoy does not")
        if k in HOP:
            continue
        if share < .8:
            notes.append(f"{name}: only on {share:.0%} of the answers, left out")
        elif len(set(vals)) == 1:
            fixed[name] = vals[0]
        elif all(re.fullmatch(r"[0-9a-f]{32}", v) for v in vals):
            random_.append(name)
        elif len(set(vals)) == len(vals) and all(re.fullmatch(r"[\w./:=+-]{8,}", v) for v in vals):
            notes.append(f"{name}: a new value each time, not 32 hex digits: add its format to decoys/main.go")
        else:
            common = max(set(vals), key=vals.count)
            fixed[name] = common
            notes.append(f"{name}: varies, taken the most common value")
    types = [dict((k.lower(), v) for k, v in hs).get("content-type", "") for _, hs in good]
    js = [t for t in types if t.startswith("application/json")]
    return {"headers": fixed, "random_headers": random_, "json_content_type": max(set(js), key=js.count) if js else "application/json", "notes": notes,
            "answers": len(good)}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("site"); p.add_argument("--host"); p.add_argument("--path", action="append", default=[])
    p.add_argument("--resolve"); p.add_argument("--har")
    a = p.parse_args()
    site = Site(a.site)
    out = site.load("headers.json") or {}
    hosts = site.cfg["hosts"]
    if a.host and a.host not in hosts:
        sys.exit(f"{a.host} is not in the hosts of site.toml")
    for host in [a.host] if a.host else hosts:
        missing = []
        if a.har:
            har = json.load(open(a.har))
            answers = [(urlsplit(e["request"]["url"]).path, e["response"]["status"], [(h["name"], h["value"]) for h in e["response"]["headers"] if not h["name"].startswith(":")])
                       for e in har["log"]["entries"] if urlsplit(e["request"]["url"]).hostname == host]
        else:
            paths = a.path or ["/"] + [r["path"] for r in sorted(site.load("paths.json") or [], key=lambda r: not r["from"].startswith("static"))
                                       if r["kind"] in ("exact", "route") and "{}" not in r["path"] and not ACTION.search(r["path"])]
            answers = []
            for q in list(dict.fromkeys(paths))[:25]:
                for _ in range(2):
                    try:
                        s, h = ask(site.cfg["base_url"], host, q, a.resolve)
                        if 300 <= s < 400 and urlsplit(dict((k.lower(), v) for k, v in h).get("location", "")).path == q + "/":
                            q += "/"             # paths.json has no final slash: this application wants it
                            s, h = ask(site.cfg["base_url"], host, q, a.resolve)
                        answers.append((q, s, h))
                    except OSError as e:
                        print(f"{host}{q}: {e}", file=sys.stderr)
                    time.sleep(.5)
            if not answers:
                sys.exit(f"{host}: no answer")
            tok = secrets.token_hex(6)
            missing = sorted({ask(site.cfg["base_url"], host, q, a.resolve)[0] for q in (f"/{tok}", f"/api/{tok}", f"/{tok}/{tok}.html")})
        got = summarize(answers)
        if not got:
            print(f"{host}: fewer than 3 pages with a 2xx answer, nothing learned. Use --path with public pages", file=sys.stderr)
            continue
        got["missing_status"] = missing or (out.get(host) or {}).get("missing_status", [])
        out[host] = got
        print(host, json.dumps(got, indent=1))
        if missing and all(s < 400 for s in missing):
            print("  unknown paths get a 2xx/3xx: only the path-spread rule can see an enumeration here")
    if not out:
        return 1
    site.save("headers.json", out)


if __name__ == "__main__":
    sys.exit(main())
