"""Evaluate the generated Cloud Armor and Alibaba files on a request. A model of the documented behaviour, not the products."""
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
