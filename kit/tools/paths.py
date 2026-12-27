#!/usr/bin/env python3
"""List the paths that an application uses, from its configuration, source code and static files.

  paths.py sites/NAME            read [sources] of site.toml, write sites/NAME/paths.json

It reads files and runs nothing. Reads: nginx, Apache, Kubernetes Ingress/HTTPRoute/VirtualService, OpenAPI, sitemap,
Express/Fastify/Koa, Flask/FastAPI, Django, Spring, Go (net/http, gin, echo, chi), Rails, Laravel, ASP.NET, Next.js,
links and fetch calls in HTML and JavaScript. Routes built at run time are not in the files: add the access logs with
tools/baseline.py, and extra_paths.
"""
import argparse, json, os, re, sys
from collections import Counter
from site_ import Site, check, norm

SKIP = {".git", "node_modules", "vendor", "__pycache__", ".venv", "venv", "target", ".next", ".idea", "testdata", "coverage"}
TESTS = re.compile(r"(_test\.go|\.(test|spec)\.[jt]sx?|(^|/)tests?/|(^|/)__tests__/)")
CODE = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".java", ".kt", ".go", ".rb", ".php", ".cs"}
CONF = {".conf", ".template", ".vhost", ".htaccess", ".inc", ""}
VERB = r"(?:get|post|put|patch|delete|head|options|all|any)"
Q = r"[\"'`]"
P = r"(/[^\"'`\s]*)"

ROUTES = {
    (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"): [
        rf"\b(?:app|router|server|fastify|api|\w*[rR]outer|\w*[aA]pp)\s*\.\s*(?:{VERB}|use|route)\s*\(\s*{Q}{P}{Q}",
        rf"\burl\s*:\s*{Q}{P}{Q}\s*,\s*(?:method|handler)", rf"@(?:Get|Post|Put|Patch|Delete|All|Controller)\(\s*{Q}([^\"'`]*){Q}"],
    (".py",): [rf"@\w+(?:\.\w+)*\.(?:route|{VERB}|websocket|api_route)\(\s*{Q}{P}{Q}", rf"\badd_url_rule\(\s*{Q}{P}{Q}",
               r"\bpath\(\s*r?[\"']([^\"']*)[\"']\s*,", rf"\bprefix\s*=\s*{Q}{P}{Q}"],
    (".java", ".kt"): [r"@(?:Get|Post|Put|Patch|Delete|Request)Mapping\(\s*(?:(?:value|path)\s*=\s*)?\{?\s*\"([^\"]*)\"", r"@Path\(\s*\"([^\"]*)\""],
    (".go",): [rf"\bHandle(?:Func)?\(\s*\"(?:[A-Z]+ )?(?:[\w.-]+)?{P}\"", rf"\.(?:GET|POST|PUT|PATCH|DELETE|HEAD|Any|Get|Post|Put|Patch|Delete|Group|Route|Mount)\(\s*\"{P}\"",
               rf"\"(?:GET|POST|PUT|PATCH|DELETE|HEAD) {P}\""],
    (".rb",): [rf"^\s*(?:{VERB}|match|scope|namespace|resources?)\s+(?:{Q}|:)([\w/:.*-]+)"],
    (".php",): [rf"Route::(?:{VERB}|match|prefix|resource)\(\s*{Q}([^\"'`]*){Q}", r"#\[Route\(\s*[\"']([^\"']+)"],
    (".cs",): [r"\bMap(?:Get|Post|Put|Patch|Delete|Group|Hub)?\(\s*\"([^\"]*)\"", r"\[(?:Route|Http\w+)\(\s*\"([^\"]*)\""],
}
ROUTES = {ext: [re.compile(r, re.M) for r in rs] for exts, rs in ROUTES.items() for ext in exts}
LINK = re.compile(r"(?:href|src|action|formaction)\s*=\s*[\"'](/[^/\"'\s][^\"'\s]*)|(?:fetch|axios(?:\.\w+)?|\$http\.\w+|http\.\w+)\s*(?:<[^>]*>)?\(\s*[\"'`](/[^/\"'`\s][^\"'`\s$]*)")


def add(found, path, kind, where):
    path = path if kind == "regex" else norm(path)
    if len(path) <= 300 and path.isprintable():
        found.setdefault((path, kind), where)


def line(text, pos):
    return text.count("\n", 0, pos) + 1


def nginx(text, rel, found):
    for m in re.finditer(r"^\s*location\s+(?:(=|\^~|~\*|~)\s+)?(\"[^\"]+\"|[^\s{]+)\s*\{", text, re.M):
        mod, p = m[1], m[2].strip('"')
        if p.startswith("@"):
            continue
        kind = "regex" if mod in ("~", "~*") else "exact" if mod == "=" else "prefix"
        add(found, p, kind, f"{rel}:{line(text, m.start())}")


def apache(text, rel, found):
    for m in re.finditer(r"^\s*(?:<Location\s+\"?|(?:Script)?Alias\s+\"?|ProxyPass\s+\"?|Redirect(?:Permanent)?\s+(?:\w+\s+)?\"?)(/[^\s\">]*)", text, re.M | re.I):
        add(found, m[1], "prefix", f"{rel}:{line(text, m.start())}")


def yaml_paths(text, rel, found):
    if re.search(r"^kind:\s*[\"']?(?:Ingress|HTTPRoute|VirtualService|IngressRoute)\b", text, re.M):
        for m in re.finditer(r"\b(path|value|prefix|exact|regex):\s*[\"']?(/[^\s\"',}]*)", text):
            exact = m[1] == "exact" or re.search(r"pathType:\s*[\"']?Exact|type:\s*Exact", text[max(0, m.start() - 80):m.end() + 80])
            kind = "regex" if m[1] == "regex" or re.search(r"[(*\\]", m[2]) else "exact" if exact else "prefix"
            add(found, m[2], kind, f"{rel}:{line(text, m.start())}")
    if re.search(r"^[\"']?(?:openapi|swagger)[\"']?\s*:", text, re.M):
        base = re.search(r"^basePath:\s*[\"']?(/[^\s\"']*)", text, re.M) or re.search(r"^\s*-\s*url:\s*[\"']?(?:https?://[^/\s\"']+)?(/[^\s\"']*)", text, re.M)
        for m in re.finditer(r"^\s{1,4}[\"']?(/[^\s\"':]*)[\"']?:\s*$", text, re.M):
            add(found, (base[1] if base else "") + m[1], "exact", f"{rel}:{line(text, m.start())}")


def openapi_json(text, rel, found):
    try:
        d = json.loads(text)
    except ValueError:
        return
    if isinstance(d, dict) and ("openapi" in d or "swagger" in d) and isinstance(d.get("paths"), dict):
        url = (d.get("servers") or [{}])[0].get("url", "") if isinstance(d.get("servers"), list) and d["servers"] else ""
        base = d.get("basePath") or re.sub(r"^https?://[^/]+", "", url)
        for p in d["paths"]:
            add(found, base + p, "exact", rel)


def next_route(rel, found):
    m = re.search(r"(?:^|/)(?:src/)?app/(?:(.*)/)?(?:page|route)\.[jt]sx?$", rel) or re.search(r"(?:^|/)(?:src/)?pages/(.*?)(?:/?index)?\.[jt]sx?$", rel)
    if m:
        segs = [s for s in (m[1] or "").split("/") if s and not re.match(r"[(@_]", s)]
        add(found, "/" + "/".join(segs), "exact", rel)
    return bool(m)


DJANGO_INCLUDE = re.compile(r"\b(?:re_)?path\(\s*r?[\"']([^\"']*)[\"']\s*,\s*include\(\s*\(?\s*[\"']([\w.]+)[\"']")
DJANGO_REGEX = re.compile(r"\bre_path\(\s*r?[\"']\^?([^\"']*)[\"']\s*,")


def django_prefixes(texts):
    """{file: prefixes} for each urls.py: a route of learning/urls.py starts where the project includes "learning.urls"."""
    module = {rel: re.sub(r"\.py$", "", rel).replace("/", ".") for rel in texts}
    included = {}                                   # file -> [(including file, prefix)]
    for rel, text in texts.items():
        for m in DJANGO_INCLUDE.finditer(text):
            # The project can sit in a subfolder: the end of the path decides.
            for other, name in module.items():
                if other != rel and ("." + name).endswith("." + m[2]):
                    included.setdefault(other, []).append((rel, m[1]))

    def of(rel, seen=()):
        if rel in seen or rel not in included:
            return [""]
        return [a.rstrip("/") + "/" + p.lstrip("^/") for parent, p in included[rel] for a in of(parent, (*seen, rel))]
    return {rel: list(dict.fromkeys(of(rel))) for rel in texts}


def scan(root, found, stats):
    root = os.path.abspath(root)
    files = [(os.path.dirname(root), os.path.basename(root))] if os.path.isfile(root) else \
        ((d, f) for d, dirs, fs in os.walk(root) if not dirs.__setitem__(slice(None), sorted(x for x in dirs if x not in SKIP)) for f in sorted(fs))
    django = {}
    for d, f in files:
        full = os.path.join(d, f)
        rel = os.path.relpath(full, os.path.dirname(root))
        ext = os.path.splitext(f)[1].lower() if not f.startswith(".") else f
        if TESTS.search(rel) or os.path.islink(full) or os.path.getsize(full) > 5_000_000:
            continue
        known = ext in CODE or ext in CONF or ext in (".yaml", ".yml", ".json", ".html", ".xml", ".tpl")
        if not known:
            continue
        with open(full, "rb") as h:
            raw = h.read()
        if b"\0" in raw[:4096]:
            continue
        text = raw.decode("utf-8", "replace")
        stats[ext or "(none)"] += 1
        if ext in CONF or "nginx" in f:
            nocomment = re.sub(r"^\s*#.*$", "", text, flags=re.M)
            nginx(nocomment, rel, found)
            apache(nocomment, rel, found)
        if ext in (".yaml", ".yml", ".tpl"):
            for doc in re.split(r"^---\s*$", text, flags=re.M):
                yaml_paths(doc, rel, found)
        if ext == ".json":
            openapi_json(text, rel, found)
        if ext == ".xml" and "<urlset" in text:
            for m in re.finditer(r"<loc>\s*https?://[^/<\s]+(/[^<\s]*)", text):
                add(found, m[1], "exact", rel)
        if ext in CODE:
            whole = rel.replace(os.sep, "/")
            next_route(whole.partition("/")[2], found) or next_route(whole, found)
        if ext == ".py" and "urlpatterns" in text:
            django[rel.replace(os.sep, "/")] = re.sub(r"^\s*#.*$", "", text, flags=re.M)     # needs all the files: see below
            continue
        for rx in ROUTES.get(ext, []):
            for m in rx.finditer(text):
                add(found, m[1], "route", f"{rel}:{line(text, m.start())}")
        if ext in (".html", ".js", ".mjs", ".ts", ".tsx", ".jsx"):
            for m in LINK.finditer(text):
                add(found, m[1] or m[2], "exact", f"{rel}:{line(text, m.start())}")
    for rel, prefixes in django_prefixes(django).items():
        for rx in ROUTES[".py"]:
            for m in rx.finditer(django[rel]):
                for a in prefixes:
                    add(found, a.rstrip("/") + "/" + m[1].lstrip("/"), "route", f"{rel}:{line(django[rel], m.start())}")
        for m in DJANGO_REGEX.finditer(django[rel]):
            for a in prefixes:
                add(found, "^/" + a.strip("/") + ("/" if a.strip("/") else "") + m[1], "regex", f"{rel}:{line(django[rel], m.start())}")


def static(spec, base, found):
    folder, _, prefix = spec.partition("=")
    folder = os.path.join(base, folder)
    if not os.path.isdir(folder):
        sys.exit(f"not a folder: {folder}")
    for d, _, fs in os.walk(folder):
        for f in fs:
            rel = os.path.relpath(os.path.join(d, f), folder).replace(os.sep, "/")
            add(found, f"{prefix}/{rel}", "exact", f"static {folder}")
            if f == "index.html":
                add(found, f"{prefix}/{os.path.dirname(rel)}", "exact", f"static {folder}")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("site")
    site = Site(p.parse_args().site)
    found, stats = {}, Counter()
    for d in site.get("sources", "dirs", []):
        d = os.path.join(site.dir, d)
        if not os.path.exists(d):
            sys.exit(f"missing: {d}")
        scan(d, found, stats)
    for s in site.get("sources", "static", []):
        static(s, site.dir, found)
    for x in site.get("sources", "extra_paths", []):
        add(found, x, "exact", "site.toml")
    rows = [{"path": k[0], "kind": k[1], "from": v} for k, v in sorted(found.items())]
    if not rows:
        sys.exit("no path found: check [sources]. Nothing written")
    site.save("paths.json", rows)
    print(f"{len(rows)} paths:", dict(Counter(r["kind"] for r in rows)), "from files:", dict(stats.most_common(8)))
    cands = json.loads((site.dir.parents[1] / "decoys/candidates.json").read_text())["routes"] if (site.dir.parents[1] / "decoys/candidates.json").exists() else []
    for c in cands:
        state, why = check(c["path"], rows)
        if state != "free":
            print(f"decoy {c['path']}: {state}, {why['path']} in {why['from']}")


if __name__ == "__main__":
    main()
