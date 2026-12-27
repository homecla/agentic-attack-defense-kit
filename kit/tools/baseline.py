#!/usr/bin/env python3
"""Learn the thresholds, and the paths in use, from the access logs of normal traffic.

  baseline.py sites/NAME /var/log/nginx/access.log*                       nginx or Apache, also .gz, or a folder
  baseline.py sites/NAME LOGS --conf /etc/nginx/nginx.conf                custom log_format / LogFormat, read from there
Behind a load balancer: the client is taken from X-Forwarded-For, as [proxy] of site.toml says.
  gcloud logging read 'resource.type="http_load_balancer" AND httpRequest.requestUrl:"app.example.com"' \\
      --project P --freshness 14d --format json | baseline.py sites/NAME
  baseline.py sites/NAME export-from-sls.json elastic-hits.ndjson

Formats, recognised line by line: nginx/Apache combined, JSON of nginx, Google load balancer, Alibaba WAF (SLS), Elastic (ECS).
Writes baseline.json (no address, no query string) and observed.json. Use at least 14 days with a weekly peak and no known attack.
Clients that asked for a decoy, that name themselves as a scanner or that are in exclude_ips are left out.
"""
import argparse, gzip, json, math, re, sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
from site_ import GOOGLE_LB, Site, is_in, norm

COMBINED = re.compile(r'^(?:([\w.-]+):\d+ )?(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) \S+(?: "[^"]*" "([^"]*)")?')
SCANNER = re.compile(r"sqlmap|nuclei|ffuf|fuzz faster|dalfox|katana|nikto|masscan|zgrab|artex", re.I)
# name of the metric: (window in seconds, only error answers, floor, rule)
METRICS = {"enumeration_burst": (3600, True, 20), "slow_enumeration": (86400, True, 60), "path_spread": (86400, False, 100)}


def pick(d, *names):
    for n in names:
        v = d
        for part in n.split("/"):
            v = v.get(part) if isinstance(v, dict) else None
        if v in (None, "") and "/" in n:
            v = d.get(n.replace("/", "."))
        if v not in (None, ""):
            return v[0] if isinstance(v, list) else v
    return None


def when(v):
    if isinstance(v, (int, float)) or str(v).isdigit():
        return float(v) / (1000 if float(v) > 1e11 else 1)
    v = str(v)
    for f in ("%d/%b/%Y:%H:%M:%S %z",):
        try:
            return datetime.strptime(v, f).timestamp()
        except ValueError:
            pass
    d = datetime.fromisoformat(v)
    return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp()


# ---- custom formats: a log_format of nginx or a LogFormat of Apache becomes a regex ----
NGINX = {"remote_addr": "ip", "realip_remote_addr": "", "http_x_forwarded_for": "xff", "time_local": "t", "time_iso8601": "t", "msec": "t", "request": "req",
         "request_uri": "uri", "uri": "uri", "status": "st", "host": "host", "http_host": "host", "http_user_agent": "ua"}
APACHE = {"h": "ip", "a": "ip", "t": "tb", "r": "req", "U": "uri", "s": "st", "v": "host", "V": "host",
          "{x-forwarded-for}i": "xff", "{user-agent}i": "ua", "{host}i": "host"}


def compile_format(text, apache):
    rx, used, pos = "", set(), 0
    token = r"%[<>]?(\{[^}]*\}\w+|[a-zA-Z])" if apache else r"\$\{?(\w+)\}?"
    for m in re.finditer(token, text):
        rx += re.escape(text[pos:m.start()])
        pos = m.end()
        name = APACHE.get(m[1].lower() if m[1].startswith("{") else m[1]) if apache else NGINX.get(m[1])
        after = text[pos:pos + 1]
        body = "[^" + re.escape(after) + "]*" if after and after != " " else r"\S*"
        if after == '"':
            body = r'(?:\\.|[^"\\])*'
        elif m[1] in ("http_x_forwarded_for", "{X-Forwarded-For}i") and after != '"':
            body = r"(?:[\da-fA-F.:-]+(?:, ?)?)+"
        if name == "tb":
            name, body = "t", r"[^\]]+"
            rx += r"\["
            rx += f"(?P<t>{body})\\]" if "t" not in used else body + r"\]"
        else:
            rx += f"(?P<{name}>{body})" if name and name not in used else body
        used.add(name)
    if not {"t", "st"} <= used or not {"req", "uri"} & used or not {"ip", "xff"} & used:
        return None
    return re.compile("^" + rx + re.escape(text[pos:]))


def formats_of(files):
    out = []
    for f in files:
        text = re.sub(r"^\s*#.*$", "", f.read_text(errors="replace"), flags=re.M)
        for m in re.finditer(r"\blog_format\s+(\S+)\s+(?:escape=\w+\s+)?((?:'[^']*'\s*|\"[^\"]*\"\s*)+);", text):
            body = "".join(a or b for a, b in re.findall(r"'([^']*)'|\"([^\"]*)\"", m[2]))
            if not body.lstrip().startswith("{"):       # JSON lines need no format
                out.append((m[1], compile_format(body, False)))
        for m in re.finditer(r'^\s*LogFormat\s+"((?:\\.|[^"\\])*)"\s*(\S*)', text, re.M | re.I):
            out.append((m[2] or "LogFormat", compile_format(m[1].replace('\\"', '"'), True)))
    for name, rx in out:
        print(f"log format {name}: " + ("understood" if rx else "no address, time, path or status in it: skipped"), file=sys.stderr)
    return [rx for _, rx in out if rx]


BEHIND = Counter()      # addresses to the right of the client: they must all be trusted proxies


def forwarded(value, n):
    ips = [x.strip() for x in (value or "").split(",") if x.strip() not in ("", "-")]
    if not n or len(ips) < n:
        return None
    BEHIND.update(set(ips[len(ips) - n + 1:]))
    return ips[-n]


def custom(l, formats, xff):
    for rx in formats:
        m = rx.match(l)
        if not m:
            continue
        g = m.groupdict()
        url = g.get("uri") or (g.get("req") or "").split(" ")[1:2]
        url = url[0] if isinstance(url, list) and url else url
        ip = forwarded(g.get("xff"), xff) or g.get("ip")
        if url and ip:
            return ip, when(float(g["t"]) if re.fullmatch(r"\d+\.\d+", g["t"]) else g["t"]), g.get("host"), urlsplit("http://x" + url).path, int(g["st"]), g.get("ua") or ""
    return None


def from_json(d, xff=0):
    d = d.get("_source", d)
    if d.get("transaction") or pick(d, "event/dataset") not in (None, "gateway", "nginx.access", "apache.access"):
        return None
    ip = forwarded(pick(d, "http_x_forwarded_for", "x_forwarded_for", "xff"), xff) or pick(d, "httpRequest/remoteIp", "client_ip", "real_client_ip", "source/ip", "remote_addr")
    t = pick(d, "timestamp", "@timestamp", "time", "time_iso8601")
    url = pick(d, "httpRequest/requestUrl", "uri", "request_uri", "request_path", "url/original", "url/path")
    st = pick(d, "httpRequest/status", "status", "http/response/status_code")
    if not (ip and t and url and st):
        return None
    u = urlsplit(url if "://" in url else "http://x" + url)
    host = pick(d, "host/name") if isinstance(d.get("host"), dict) else d.get("host")
    return ip, when(t), (u.hostname if u.hostname != "x" else host), u.path, int(st), pick(d, "httpRequest/userAgent", "user_agent/original", "user_agent", "http_user_agent") or ""


def parse(stream, bad, formats=(), xff=0):
    head = stream.read(1)
    if head == "[":                       # one JSON array, as gcloud writes it
        for d in json.loads("[" + stream.read()):
            r = from_json(d, xff)
            if r: yield r
            else: bad.append(1)
        return
    first = True
    for l in stream:
        l, first = (head + l if first else l), False
        if not l.strip():
            continue
        try:
            if "{" in l[:80]:
                r = from_json(json.loads(l[l.index("{"):]), xff)
            else:
                m = COMBINED.match(l)
                r = custom(l, formats, xff) if formats else None
                if not r and m:
                    r = m[2], when(m[3]), m[1], urlsplit("http://x" + m[5]).path if m[5].startswith("/") else m[5], int(m[6]), m[7] or ""
        except (ValueError, TypeError, AttributeError):
            r = None
        if r: yield r
        else: bad.append(1)


def windows(rows, size):
    """Most distinct paths of one client in any window: two sets of buckets, half a window apart."""
    best = 0
    for shift in (0, size / 2):
        b = defaultdict(set)
        for t, p in rows:
            b[int((t + shift) // size)].add(p)
        best = max([best] + [len(s) for s in b.values()])
    return best


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("site"); p.add_argument("logs", nargs="*", type=Path)
    p.add_argument("--conf", action="append", type=Path, default=[], help="nginx or Apache configuration with the log formats")
    p.add_argument("--xff-from-right", type=int, metavar="N", help="instead of client_from_right of site.toml: client = N-th address from the right of X-Forwarded-For. Never the first: clients can forge it")
    p.add_argument("--factor", type=float, default=1.5, help="margin over the 99.9th percentile of the clients")
    a = p.parse_args()
    site = Site(a.site)
    n, trusted, _ = site.proxy(required=False)
    n = n if a.xff_from_right is None else a.xff_from_right
    hosts, excluded = set(site.cfg["hosts"]), set(site.get("detection", "exclude_ips", []))
    missing = {s for h in (site.load("headers.json") or {}).values() for s in h["missing_status"] if s >= 400} | {404}
    cand = {norm(r["path"]).lower() for r in json.loads((site.dir.parents[1] / "decoys/candidates.json").read_text())["routes"]}
    # A decoy path that many clients open with success is a page of the application, and not a sign of an attack.
    rows, bad, hostile, other, proxied = defaultdict(list), [], set(), 0, 0
    ok_by_path = defaultdict(set)
    formats = formats_of(a.conf)
    files = [g for f in a.logs for g in (sorted(x for x in f.iterdir() if x.is_file()) if f.is_dir() else [f])]
    for stream in ((gzip.open if f.suffix == ".gz" else open)(f, "rt", errors="replace") for f in files) if files else [sys.stdin]:
        for ip, t, host, path, status, ua in parse(stream, bad, formats, n):
            if host and host not in hosts:
                other += 1
                continue
            if is_in(ip, trusted):          # a health check, or a log without the client
                proxied += 1
                continue
            rows[ip].append((t, path, status))
            if status < 400:
                ok_by_path[path].add(ip)
            if SCANNER.search(ua) or ip in excluded:
                hostile.add(ip)
    wrong = {ip: k for ip, k in BEHIND.items() if trusted and not is_in(ip, trusted)}
    if wrong:
        print(f"WARNING: {len(wrong)} addresses that are not in [proxy] trusted stand to the right of the client, for example "
              + ", ".join(sorted(wrong, key=wrong.get, reverse=True)[:3]) + ". client_from_right is wrong, or a proxy is missing: nginx would take it for the client.", file=sys.stderr)
    if not rows and proxied:
        sys.exit(f"all the {proxied} requests come from the addresses in [proxy] trusted: the log shows the load balancer and not the clients. Log $http_x_forwarded_for, or check client_from_right. Nothing written")
    if not rows:
        sys.exit(f"no usable line ({len(bad)} not understood, {other} of other hosts). Nothing written")
    total = sum(map(len, rows.values()))
    top = Counter({ip: len(rs) for ip, rs in rows.items()}).most_common(1)[0]
    google = sum(len(rs) for ip, rs in rows.items() if is_in(ip, GOOGLE_LB)) / total
    # A company network has private clients too, but many of them: few addresses with all the traffic are proxies.
    proxy = proxied > total or bool(wrong) or total >= 100 and (google > .5 or top[1] / total > .3 or len(rows) < 20 and total / len(rows) > 500)
    if proxy:
        print("WARNING: most requests come from very few addresses, or from Google's load balancers. The log shows the load balancer and not the clients: "
              "fill in [proxy] of site.toml, or log $http_x_forwarded_for.", file=sys.stderr)
    for ip, rs in rows.items():
        if any(norm(p).lower() in cand and len(ok_by_path[p]) < 5 for _, p, _ in rs):
            hostile.add(ip)
    clean = {ip: rs for ip, rs in rows.items() if ip not in hostile}
    times = [t for rs in rows.values() for t, _, _ in rs]
    days = (max(times) - min(times)) / 86400
    res = {"clients": len(clean), "left_out": len(hostile), "requests": sum(map(len, clean.values())), "days": round(days, 2),
           "not_understood": len(bad), "other_hosts": other, "from_proxies": proxied, "missing_status": sorted(missing), "metrics": {}}
    res["reliable"] = days >= 7 and len(clean) >= 1000 and not proxy
    for name, (size, errors, floor) in METRICS.items():
        v = sorted(windows([(t, q) for t, q, s in rs if not errors or s in missing], size) for rs in clean.values()) or [0]
        p999 = v[min(len(v) - 1, math.ceil(len(v) * .999) - 1)]
        th = max(floor, math.ceil(p999 * a.factor))
        res["metrics"][name] = {"threshold": th, "p50": v[len(v) // 2], "p999": p999, "max": v[-1],
                                "normal_clients_over": sum(x >= th for x in v),
                                "left_out_clients_over": sum(windows([(t, q) for t, q, s in rows[ip] if not errors or s in missing], size) >= th for ip in hostile)}
    site.save("baseline.json", res)
    good = defaultdict(set)
    for ip, rs in clean.items():
        for _, q, s in rs:
            if s < 400:
                good[norm(q)].add(ip)
    few = 3 if len(clean) >= 100 else 1
    site.save("observed.json", [{"path": q, "kind": "exact", "from": f"logs, {len(c)} clients"} for q, c in sorted(good.items()) if len(c) >= few and q.isprintable()])
    print(json.dumps(res, indent=1))
    if not res["reliable"]:
        print("NOT RELIABLE: under 7 days, under 1000 clients, or the addresses are not the clients. build.py keeps the default thresholds when they are higher.", file=sys.stderr)


if __name__ == "__main__":
    main()
