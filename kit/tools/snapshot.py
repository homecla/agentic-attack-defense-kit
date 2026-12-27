#!/usr/bin/env python3
"""Copy the public pages of an application, for the honeypot.

  snapshot.py sites/NAME [--max 300] [--resolve IP:PORT]      GET, 2 requests a second, no cookie, only the hosts of site.toml

Writes sites/NAME/snapshot/: pages.json, files/, and report.md to READ before build.py. It takes HTML, scripts, styles, images and fonts, starting
from "/" and from the paths of paths.json and observed.json. JSON and other data may belong to your users: they are listed, and copied only when
[honeypot] include names them. It also learns what an unknown path answers, the redirects inside the site, and which cookies the pages set:
their names and attributes, never a value. Session tokens in the pages become a new random value at each answer.
"""
import argparse, hashlib, json, re, secrets, shutil, sys, time
from urllib.parse import urljoin, urlsplit
from headers import ACTION, HOP, fetch
from site_ import Site

OK = re.compile(r"text/(html|css|javascript)|application/(javascript|x-javascript|manifest\+json|wasm)|image/|font/|application/font|application/vnd\.ms-fontobject")
FONT = re.compile(r"\.(woff2?|ttf|otf|eot)$", re.I)      # many servers send them as application/octet-stream
KEEP = {"cache-control", "etag", "last-modified"}
DROP = HOP - KEEP | {"server"}                            # nginx puts its own Server, like for the application
TOKEN = re.compile(rb"""((?:csrf|xsrf|token|nonce)[^<>]{0,60}?["'])([A-Za-z0-9_-]{16,128})(?=["'])""", re.I)
DIAG = re.compile(r"^/(env|metrics|actuator|heapdump|configprops|debug|server-status|phpinfo)", re.I)
PRIVATE = {"e-mail address": rb"[\w.+-]+@[\w-]+\.[a-z]{2,}", "private key": rb"-----BEGIN [A-Z ]*PRIVATE KEY", "cloud key": rb"\b(AKIA|LTAI|AIza)[\w-]{12,}",
           "password or token": rb"(?i)(password|secret|api_?key|token)[\"']?\s*[:=]\s*[\"'][^\"'\s]{8,}[\"']"}
MAX_TOTAL = 60_000_000


def links(url, body):
    text = body.decode("utf-8", "replace")
    for m in re.finditer(r"""(?:href|src)\s*=\s*["']?([^"'\s>]+)|url\(\s*["']?([^"')\s]+)""", text, re.I):
        u = urlsplit(urljoin(url, m[1] or m[2]))
        if u.scheme in ("http", "https"):
            yield u.hostname, u.path or "/"


def clean(headers, body):
    """The headers to send again, and the body: values of one session become {{rand:LENGTH}}."""
    keep = {}
    for k, v in headers:
        if k.lower() == "set-cookie":
            name, _, rest = v.partition("=")
            val, _, attrs = rest.partition(";")
            attrs = [x.strip() for x in attrs.split(";") if x.strip() and not x.strip().lower().startswith("expires=")]
            keep["Set-Cookie"] = "; ".join([f"{name}={{{{rand:{len(val)}}}}}", *attrs]) if val else v
        elif k.lower() not in DROP:
            keep[k] = "{{hex}}" if re.fullmatch(r"[0-9a-f]{32}", v) else v
    return keep, TOKEN.sub(lambda m: m[1] + b"{{rand:%d}}" % len(m[2]), body)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("site"); p.add_argument("--max", type=int, default=300); p.add_argument("--resolve"); p.add_argument("--delay", type=float, default=.5)
    a = p.parse_args()
    site = Site(a.site)
    base, include = site.cfg["base_url"], set(site.get("honeypot", "include", []))
    used = [r["path"] for r in (site.load("paths.json") or []) + (site.load("observed.json") or []) if r["kind"] in ("exact", "route")]
    known = [q for q in used if "{}" not in q]
    params = [q.split("{}")[0] for q in used if "{}" in q and q.split("{}")[0].endswith("/")]      # /page/{}: an unknown page can answer in its own way
    decoys = {r["path"] for r in json.loads((site.dir.parents[1] / "decoys/candidates.json").read_text())["routes"]}
    tmp = site.dir / "snapshot.new"
    shutil.rmtree(tmp, ignore_errors=True); (tmp / "files").mkdir(parents=True)
    out, report, size = {}, ["# Copied pages: read before use", "The honeypot shows these to an attacker. Nothing here may be private."], 0

    def get(host, path):
        time.sleep(a.delay)
        try:
            s, h, b = fetch(base, host, path, a.resolve, 5_000_001)
        except OSError as e:
            print(f"{host}{path}: {e}", file=sys.stderr)
            return None
        keep, b = clean(h, b) if "html" in dict((k.lower(), v) for k, v in h).get("content-type", "") else (clean(h, b)[0], b)
        return s, {k.lower(): v for k, v in h}, b, keep

    def save(body):
        name = hashlib.sha256(body).hexdigest()[:24]
        (tmp / "files" / name).write_bytes(body)
        return name

    for host in site.cfg["hosts"]:
        pages, missing, skipped, warn = {}, [], {}, []
        # What an unknown path answers: at the root, under each first folder in use, and where a route takes a parameter.
        tops = list(dict.fromkeys(["/", "/api/"] + ["/" + q.split("/")[1] + "/" for q in known if q.count("/") > 1] + params))[:20]
        unknown = set()
        for top in tops:
            path = top + secrets.token_hex(6)
            got = get(host, path)
            if not got:
                continue
            s, h, b, keep = got
            b2 = b.replace(path.encode(), b"{{path}}")
            if path.split("/")[-1].encode() in b2:
                warn.append(f"the answer to unknown paths under `{top}` repeats a part of the path: compare it by hand")
            unknown.add(hashlib.sha256(b).hexdigest())
            missing.append({"path": top, "status": s, "content_type": h.get("content-type", "text/plain"), "headers": {k: v for k, v in keep.items() if k.lower() != "etag" or b2 == b}, "file": save(b2)})
        if not missing:
            sys.exit(f"{host}: no answer")
        # The same answer as the root adds nothing.
        missing = [m for m in missing if m["path"] == "/" or any((m[k] != missing[0][k]) for k in ("status", "content_type", "file"))]
        queue = list(dict.fromkeys(["/", "/robots.txt", "/favicon.ico", *sorted(include), *known]))
        seen, slash = set(queue), None
        while queue and len(pages) + len(skipped) < a.max and size < MAX_TOTAL:
            path = queue.pop(0)
            if path not in include and (ACTION.search(path) and not re.search(r"\.(js|css|png|svg|jpg|woff2?)$", path) or DIAG.match(path)) or path in decoys:
                skipped[path] = "not asked: it looks like an action, a diagnostic page or a decoy"
                continue
            got = get(host, path)
            if not got:
                continue
            s, h, b, keep = got
            t = h.get("content-type", "")
            to = urlsplit(urljoin(f"{base}{path}", h.get("location", "")))
            if s in (301, 302, 303, 307, 308) and h.get("location") and to.hostname in (host, urlsplit(base).hostname):
                pages[path] = {"status": s, "content_type": t, "headers": {**keep, "Location": h["location"]}, "file": save(b)}
                if to.path == path + "/":
                    slash = pages[path]
                if to.path not in seen:
                    seen.add(to.path); queue.insert(0, to.path)
                continue
            if s != 200 or len(b) > 5_000_000 or hashlib.sha256(b).hexdigest() in unknown and path != "/":
                if s != 404 and s != 200 or len(b) > 5_000_000:
                    skipped[path] = f"answer {s}, {len(b)} bytes"
                continue
            if not (OK.match(t) or FONT.search(path) or path in include or path in ("/robots.txt",)):
                skipped[path] = f"data ({t or 'no type'})"
                continue
            size += len(b)
            pages[path] = {"status": 200, "content_type": t, "headers": keep, "file": save(b)}
            if path in include or t.startswith("text/html"):
                hit = [n for n, rx in PRIVATE.items() if re.search(rx, b)]
                if hit:
                    warn.append(f"`{path}` may hold: {', '.join(hit)}")
                if "Index of " in b[:3000].decode("latin1") or "listing directory" in b[:3000].decode("latin1"):
                    warn.append(f"`{path}` is a list of files: is it meant to be public?")
            if t.startswith(("text/html", "text/css")):
                for h2, q in links(f"{base}{path}", b):
                    if h2 in (host, urlsplit(base).hostname) and q not in seen:
                        seen.add(q); queue.append(q)
        # Seen once, the redirect to the address with a final slash holds for the other pages too.
        for q in [q for q, v in pages.items() if slash and v["status"] == 200 and q.endswith("/") and q != "/" and q[:-1] not in pages]:
            pages[q[:-1]] = {**slash, "headers": {**slash["headers"], "Location": q}}
        out[host] = {"pages": pages, "missing": missing}
        report += [f"\n## {host}", f"{len(pages)} pages copied. Unknown paths: " + ", ".join(f"`{m['path']}` {m['status']}" for m in missing)]
        report += ["\n### To check"] + [f"- {w}" for w in warn] if warn else []
        report += ["\n### Not copied", "The honeypot answers these like an unknown path. An attacker who saw the real answer can notice: add public data to `include`, or a `[[honeypot.replies]]`."]
        report += [f"- `{q}`: {w}" for q, w in sorted(skipped.items())] or ["- nothing"]
        report += ["\n### Copied"] + [f"- `{q}` {v['headers'].get('Location') and '-> ' + v['headers']['Location'] or v['content_type']}" for q, v in sorted(pages.items())]
        print(f"{host}: {len(pages)} pages, {len(skipped)} not copied, {len(warn)} to check" + (", stopped at the limit" if queue else ""))
    (tmp / "pages.json").write_text(json.dumps(out, indent=1) + "\n")
    (tmp / "report.md").write_text("\n".join(report) + "\n")
    shutil.rmtree(site.dir / "snapshot", ignore_errors=True)
    tmp.rename(site.dir / "snapshot")
    print(site.dir / "snapshot/report.md")


if __name__ == "__main__":
    main()
