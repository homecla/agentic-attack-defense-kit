"""Evaluate the generated files for Cloud Armor, Alibaba, Azure and Cloudflare on a request. A model of the documented behaviour, not the products."""
import json, re, shlex
from urllib.parse import unquote_plus, unquote


class S(str):
    def matches(s, rx): return bool(re.search(rx.replace("(?s)(?i)", "(?si)"), s))
    def contains(s, x): return x in s
    def startsWith(s, x): return s.startswith(x)
    def endsWith(s, x): return s.endswith(x)
    def lower(s): return S(str.lower(s))
    def urlDecode(s): return S(unquote_plus(s))
    urlDecodeUni = urlDecode


class H(dict):
    def __missing__(self, k): raise KeyError(k)


def in_net(ip, net):
    import ipaddress
    return ipaddress.ip_address(ip) in ipaddress.ip_network(net, strict=False)


def armor(script, req):
    """Priorities of the custom rules that match, in order."""
    hit = []
    for cmd in re.split(r"\n\n", script):
        if " rules create " not in cmd or "evaluatePreconfiguredWaf" in cmd:
            continue
        w = shlex.split(re.sub(r"\$\(\(BASE \+ (\d+)\)\)", r"\1", cmd))
        expr, rid = w[w.index("--expression") + 1], w[w.index("--description") + 1].split()[0]
        assert len(expr) <= 2048 and all(len(x) <= 1024 for x in re.split(r"&&|\|\|", expr))
        py = expr.replace("&&", " and ").replace("||", " or ")
        py = re.sub(r"!(?=[\(h])", " not ", py)
        py = re.sub(r"has\(request\.headers\['([\w-]+)'\]\)", r"('\1' in headers)", py)
        py = re.sub(r"request\.headers\[", "headers[", py)
        for a in ("path", "query", "method", "body"):
            py = py.replace(f"request.{a}", f"r_{a}")
        env = {"headers": H({k.lower(): S(v) for k, v in req["headers"].items()}), "r_path": S(req["path"]), "r_query": S(req["query"]),
               "r_method": S(req["method"]), "r_body": S(req["body"]), "inIpRange": lambda ip, n: in_net(ip, n), "origin": type("O", (), {"ip": req["ip"]})}
        if eval(py, {"__builtins__": {}}, env):
            hit.append(int(rid))
    return hit


def ali_value(c, req):
    k, h = c["key"], {a.lower(): b for a, b in req["headers"].items()}
    q = dict(p.partition("=")[::2] for p in req["query"].split("&") if p)
    b = dict(p.partition("=")[::2] for p in req["body"].split("&") if p)
    return {"URL": req["path"] + ("?" + req["query"] if req["query"] else ""), "URLPath": unquote(req["path"]), "Params": unquote_plus(req["query"]),
            "Http-Method": req["method"], "IP": req["ip"], "Post-Body": unquote_plus(req["body"]), "Header": h.get(c.get("subKey", "").lower()),
            "Query-Arg": unquote_plus(q[c["subKey"]]) if c.get("subKey") in q else None, "Post-Arg": unquote_plus(b[c["subKey"]]) if c.get("subKey") in b else None,
            }.get(k, h.get(k.lower()))


def ali_match(c, req):
    v, op, arg = ali_value(c, req), c["opValue"], c["values"]
    neg = op in ("ne", "not-contain", "all-not-match", "all-not-contain", "not-regex")
    if op == "exists":
        return v is not None
    if v is None:
        return neg
    lst = arg.lower().split(",")
    if c["key"] == "IP":
        r = any(in_net(v, n) for n in lst)
    else:
        r = {"eq": lambda: v == arg, "contain": lambda: arg in v, "prefix-match": lambda: v.startswith(arg), "suffix-match": lambda: v.endswith(arg),
             "match-one": lambda: v.lower() in lst, "contain-one": lambda: any(x in v.lower() for x in lst), "regex": lambda: bool(re.search(arg, v))
             }[{"ne": "eq", "not-contain": "contain", "all-not-match": "match-one", "all-not-contain": "contain-one", "not-regex": "regex"}.get(op, op)]()
    return r != neg


def alibaba(rules, req):
    return sorted({int(r["name"].split("_")[1]) for r in rules if all(ali_match(c, req) for c in r["conditions"])})


def azure(template, req, full_uri=False):
    """Custom rules that match. The docs show the URI with and without the host: full_uri chooses."""
    p = template["resources"][0]["properties"]["customRules"]
    rules, h = p["rules"] if isinstance(p, dict) else p, {k.lower(): v for k, v in req["headers"].items()}
    assert len(rules) <= 100 and len({r["priority"] for r in rules}) == len(rules) == len({r["name"] for r in rules}) and all(1 <= r["priority"] <= 100 for r in rules)
    uri, hit = ("https://site.example" if full_uri else "") + req["path"] + ("?" + req["query"] if req["query"] else ""), set()
    for r in rules:
        ok = True
        for m in r["matchConditions"]:
            var = m["matchVariables"][0] if "matchVariables" in m else {"variableName": m["matchVariable"], "selector": m["selector"]}
            sel, vals = var.get("selector"), m.get("matchValues", m.get("matchValue"))
            assert len(vals) <= 10 and all(len(v) <= 256 for v in vals)
            v = {"RequestUri": uri, "QueryString": req["query"], "RequestMethod": req["method"], "RequestBody": req["body"], "RemoteAddr": req["ip"], "SocketAddr": req["ip"]}.get(var["variableName"], h.get((sel or "").lower()))
            op, neg = m["operator"].lower(), m.get("negationConditon", m.get("negateCondition"))
            if v is None:
                ok = False          # a missing header: here every negated rule also asks that the header is there
                break
            for t in m["transforms"]:
                v = {"Lowercase": str.lower, "UrlDecode": unquote_plus}[t](v)
            f = {"any": lambda x: True, "equal": lambda x: v == x, "contains": lambda x: x in v, "beginswith": lambda x: v.startswith(x), "endswith": lambda x: v.endswith(x), "regex": lambda x: bool(re.search(x, v)),
                 "ipmatch": lambda x: in_net(v, x), "greaterthanorequal": lambda x: len(v) >= int(x)}[op]
            ok = ok and (op == "any" or any(map(f, vals))) != neg
        if ok:
            hit.add(int(re.match(r"kit(\d+)", r["name"])[1]))
    return sorted(hit)


def cf_eval(expr, req):
    """A small interpreter for the part of the Rules language that convert.py writes."""
    toks = re.findall(r'r(#*)"(.*?)"\1(?=[\s)}\],]|$)|"([^"]*)"|(\[\*\])|([a-z_][a-z_.]*|[0-9a-f][0-9a-f.:/]*)|([(){}\[\],])', expr)
    toks = [("s", b if a or b or not (c or d or e or f) and b else c) if not (d or e or f) else ("*", d) if d else ("w", e) if e else ("p", f) for a, b, c, d, e, f in toks]
    h, i = {k.lower(): [v] for k, v in req["headers"].items()}, 0
    fields = {"http.user_agent": h.get("user-agent", [""])[0], "http.request.uri.path": req["path"], "http.request.uri.query": req["query"], "http.request.uri": req["path"] + ("?" + req["query"] if req["query"] else ""),
              "http.request.method": req["method"], "http.request.body.raw": req["body"], "http.request.headers": h, "ip.src": req["ip"]}
    each = lambda f, v: [f(x) for x in v] if isinstance(v, list) else f(v)

    class Whole(list):
        """An array without [*]: only len() takes it."""

    def take(want=None):
        nonlocal i
        t = toks[i]; i += 1
        assert want is None or t[1] == want and t[0] != "s", (t, want, expr)
        return t

    def value():
        k, t = take()
        if k == "s":
            return t
        if toks[i:i + 1] == [("p", "(")]:
            take("("); args = [compare()]
            while toks[i] == ("p", ","):
                take(","); args.append(value())
            take(")")
            v = {"any": lambda a: any(a), "lower": lambda a: each(str.lower, a), "url_decode": lambda a, *_: each(unquote_plus, a), "len": lambda a: len(a) if isinstance(a, Whole) else each(len, a)}[t](*args)
        else:
            v = int(t) if t.isdigit() else fields[t]
        if toks[i:i + 1] == [("p", "[")]:
            take("["); v = Whole(v.get(take()[1], [])); take("]")
        if i < len(toks) and toks[i][0] == "*":
            assert isinstance(v, list), expr
            take(); v = list(v)
        return v

    def compare():
        v = value()
        op = toks[i][1] if i < len(toks) and toks[i][0] == "w" else ""
        if op not in ("eq", "ne", "gt", "contains", "matches", "in", "strict"):
            return v
        assert not isinstance(v, Whole), expr
        take()
        if op == "strict":
            take("wildcard")
        if op == "in":
            take("{"); s = []
            while toks[i] != ("p", "}"):
                s.append(take()[1])
            take("}")
            return each(lambda x: any(in_net(x, n) for n in s) if v == req["ip"] else x in s, v)
        w = value()
        wild = lambda x: re.fullmatch("".join(".*" if p == "*" else re.escape(p[-1]) for p in re.findall(r"\\.|.", w)), x, re.S) is not None
        return each({"eq": lambda x: x == w, "ne": lambda x: x != w, "gt": lambda x: x > w, "contains": lambda x: w in x, "matches": lambda x: bool(re.search(w, x)), "strict": wild}[op], v)

    def unary():
        if toks[i] == ("w", "not"):
            take(); return not unary()
        if toks[i] == ("p", "("):
            take("("); v = either(); take(")"); return v
        v = compare()
        assert isinstance(v, bool), expr
        return v

    def both():
        v = unary()
        while i < len(toks) and toks[i] == ("w", "and"):
            take(); w = unary(); v = v and w
        return v

    def either():
        v = both()
        while i < len(toks) and toks[i] == ("w", "or"):
            take(); w = both(); v = v or w
        return v
    v = either()
    assert i == len(toks), (expr, toks[i:])
    return v


def cloudflare(rules, req):
    for r in sum(rules.values(), []):
        assert len(r["expression"]) <= 4096
    return sorted(int(r["description"].split()[0][4:]) for r in sum(rules.values(), []) if cf_eval(r["expression"], req))
