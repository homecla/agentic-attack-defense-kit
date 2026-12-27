#!/usr/bin/env python3
"""Convert ModSecurity rules to Cloud Armor (gcloud script), Alibaba Cloud WAF 3.0 (JSON for CreateDefenseRule),
Azure WAF on Application Gateway and on Front Door (ARM templates) and Cloudflare (JSON for cloudflare_apply.py).

  convert.py RULES.conf [MORE.conf ...] --out DIR [--enforce] [--partial]

Without --enforce, Cloud Armor rules are in preview and the others only log.
DIR/report.md says, for each rule and platform: converted, converted with a note, or NOT converted.
Exit code 1 if a rule was not converted (--partial accepts it).
"""
import argparse, json, re, shlex, sys
from dataclasses import dataclass, field
from pathlib import Path


class Unsupported(Exception):
    pass


@dataclass
class Cond:
    variables: list      # [(NAME, selector or None)]
    op: str
    arg: str
    neg: bool
    lower: bool = False
    decode: str = ""     # "", urlDecode, urlDecodeUni


@dataclass
class Rule:
    id: int
    msg: str
    action: str          # deny | pass | allow
    conds: list = field(default_factory=list)
    rate: tuple = None   # (count, seconds, ban seconds or 0)
    first: bool = False  # tag kit/first
    where: str = ""
    error: str = ""


# ---------- reading ModSecurity ----------

def directives(text):
    """Yield (line number, logical line), with continuation lines joined."""
    buf, start = "", 0
    for n, line in enumerate(text.splitlines(), 1):
        if not buf:
            start = n
            if line.strip().startswith("#"):
                yield n, line.strip()
                continue
        if line.rstrip().endswith("\\"):
            buf += line.rstrip()[:-1] + " "
            continue
        buf += line
        if buf.strip():
            yield start, buf.strip()
        buf = ""
    if buf.strip():
        yield start, buf.strip()


def words(line):
    """Split like Apache: spaces, double quotes, and only \\" as an escape. Regex backslashes stay as they are."""
    out = [m.group(1).replace('\\"', '"') if m.group(1) is not None else m.group(2)
           for m in re.finditer(r'"((?:\\.|[^"\\])*)"|(\S+)', line)]
    return out


def split_actions(text):
    return [a.strip() for a in re.findall(r"(?:'(?:\\.|[^'\\])*'|[^,'])+", text) if a.strip()]


VARS = {"REQUEST_URI", "REQUEST_FILENAME", "QUERY_STRING", "REQUEST_METHOD", "REMOTE_ADDR", "REQUEST_BODY",
        "ARGS", "REQUEST_HEADERS", "REQUEST_COOKIES"}
OPS = {"rx", "pm", "streq", "contains", "beginswith", "endswith", "ipmatch"}


def condition(var, op, actions):
    variables = []
    for v in var.split("|"):
        name, _, sel = v.partition(":")
        if name.upper() not in VARS or v[0] in "!&" or sel.startswith("/"):
            raise Unsupported(f"variable {v}")
        if name.upper() in ("REQUEST_HEADERS", "REQUEST_COOKIES") and not sel:
            raise Unsupported(f"{name} without a name: choose one")
        variables.append((name.upper(), sel or None))
    m = re.match(r"(!?)@(\w+)\s*(.*)$", op, re.S)
    neg, name, arg = m.groups() if m else (("!", "rx", op[1:]) if op.startswith("!") else ("", "rx", op))
    if name.lower() not in OPS:
        raise Unsupported(f"operator @{name}")
    if "%{" in arg:
        raise Unsupported("a variable inside the operator")
    c = Cond(variables, name.lower(), arg, bool(neg))
    for t in [a[2:] for a in actions if a.startswith("t:")]:
        if t == "none":
            c.lower, c.decode = False, ""
        elif t == "lowercase":
            c.lower = True
        elif t in ("urlDecode", "urlDecodeUni"):
            c.decode = t
        else:
            raise Unsupported(f"transformation t:{t}")
    if c.op == "rx":
        check_regex(arg)
    return c


def check_regex(rx):
    """RE2 is the common denominator: it has no lookaround, backreference, atomic group or possessive repeat."""
    bare = re.sub(r"\\[^1-9ZGhHRKX]", "", rx)
    bare = re.sub(r"\[\^?\]?[^\]]*\]", "[]", bare)
    for pat, what in ((r"\(\?(=|!|<=|<!)", "lookaround"), (r"\(\?>", "atomic group"), (r"\\[1-9]", "backreference"),
                      (r"[*+?}]\+", "possessive repeat"), (r"\\[ZGhHRKX]", "PCRE-only escape")):
        if re.search(pat, bare):
            raise Unsupported(f"{what} in the regex, missing in RE2")
    try:
        re.compile(rx)
    except re.error as e:
        raise Unsupported(f"regex: {e}")


def parse(files):
    rules, crs, tuning = [], None, []
    for f in files:
        chained = None
        for n, line in directives(Path(f).read_text()):
            where = f"{Path(f).name}:{n}"
            if line.startswith("#@crs"):
                opts = line[5:].split()
                crs = {"sensitivity": next((int(o.split("=")[1]) for o in opts if o.startswith("sensitivity=")), 1),
                       "sets": [o for o in opts if "=" not in o]}
                continue
            if line.startswith("#"):
                continue
            w = words(line)
            d = w[0].lower()
            if d == "secruleremovebyid":
                tuning += [("remove", int(i), None, where) for i in w[1:]]
            elif d == "secruleupdatetargetbyid":
                tuning.append(("target", int(w[1]), w[2], where))
            elif d == "secrule":
                actions = split_actions(w[3]) if len(w) > 3 else []
                if chained is None:
                    kv = dict(a.split(":", 1) for a in actions if ":" in a and not a.startswith(("t:", "tag:")))
                    act = "allow" if any(a == "allow" for a in actions) else \
                          "deny" if {"deny", "block", "drop"} & set(actions) else "pass"
                    r = Rule(int(kv.get("id", 0)), kv.get("msg", "").strip("'"), act, where=where)
                    for a in actions:
                        m = re.fullmatch(r"tag:'?kit/rate=(\d+)/(\d+)(?:;ban=(\d+))?'?", a)
                        if m:
                            r.rate = (int(m[1]), int(m[2]), int(m[3] or 0))
                        elif a.strip("'") in ("tag:'kit/first", "tag:kit/first"):
                            r.first = True
                        elif a.startswith("ctl:") or a.startswith("setvar:") and act == "pass":
                            r.error = f"action {a}"
                    rules.append(r)
                else:
                    r = chained
                try:
                    r.conds.append(condition(w[1], w[2], actions))
                except Unsupported as e:
                    r.error = r.error or str(e)
                chained = r if "chain" in actions else None
            elif d.startswith("sec"):
                rules.append(Rule(0, w[0], "pass", where=where, error=f"directive {w[0]}"))
    if len(rules) > 100 or crs and len(crs["sets"]) > 100:
        sys.exit("more than 100 rules: the priorities would overlap")
    ids = [r.id for r in rules if r.id]
    if len(ids) != len(set(ids)):
        sys.exit("duplicate rule id")
    return rules, crs, tuning


def literals(rx):
    """The values of ^(?:a|b)$ or ^/(?:a|b)/?$, or None. Returns (values, case-insensitive)."""
    ci = rx.startswith("(?i)")
    m = re.fullmatch(r"\^([\w/.\\-]*)\((?:\?:)?([^()\[\]*+?{}^$]+)\)(/\?)?\$", rx[4:] if ci else rx)
    if not m:
        return None
    vals = [m[1] + v for v in m[2].split("|")]
    if any(re.search(r"(?<!\\)\.|\\[^./-]", v) for v in vals):
        return None
    vals = [v.replace("\\", "") for v in vals]
    return [v + s for v in vals for s in (("", "/") if m[3] else ("",))], ci


# ---------- Cloud Armor ----------

MAX_SUB, MAX_SUB_CHARS, MAX_CHARS = 5, 1024, 2048   # the docs say both 5 and 10 subexpressions: the lower one is safe
INTERVALS = [10, 30, 60, 120, 180, 240, 300, 600, 900, 1200, 1800, 2700, 3600]
BANS = [60, 120, 180, 240, 300, 600, 900, 1200, 1800, 2700, 3600]


def cel_str(s):
    if not s.isprintable():
        raise Unsupported("control character in a value")
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'"


def cel_rx(rx):
    return "r'" + rx.replace("\\'", "'").replace("'", r"\x27") + "'"


def cel_cond(c, notes):
    parts = []
    if c.neg and any(n == "ARGS" for n, _ in c.variables):
        raise Unsupported("negated operator on ARGS")
    for name, sel in c.variables:
        guard, alts = "", []
        if name == "REMOTE_ADDR":
            if c.op != "ipmatch":
                raise Unsupported("REMOTE_ADDR takes @ipMatch only")
            nets = [n.strip() for n in c.arg.split(",")]
            one = [f"inIpRange(origin.ip, '{n if '/' in n else n + ('/128' if ':' in n else '/32')}')" for n in nets]
            text = " || ".join(one)
            parts.append((f"!({text})" if c.neg else text, len(one)))
            continue
        if c.op == "ipmatch":
            raise Unsupported("@ipMatch takes REMOTE_ADDR only")
        if name in ("REQUEST_HEADERS", "REQUEST_COOKIES"):
            h = sel.lower() if name == "REQUEST_HEADERS" else "cookie"
            x = f"request.headers['{h}']"
            guard = f"has({x})"
            if name == "REQUEST_COOKIES":
                raise Unsupported("a single cookie: Cloud Armor sees only the whole Cookie header")
        elif name == "ARGS" and sel:
            raise Unsupported("a single parameter: write it on QUERY_STRING with a regex")
        elif name == "ARGS":
            x = "request.query"
            notes.append("ARGS: only the query string, not the body")
        else:
            x = {"REQUEST_URI": None, "REQUEST_FILENAME": "request.path.urlDecode()", "QUERY_STRING": "request.query",
                 "REQUEST_METHOD": "request.method", "REQUEST_BODY": "request.body"}[name]
            if x is None:
                raise Unsupported("REQUEST_URI: use REQUEST_FILENAME and QUERY_STRING")
            if name == "REQUEST_BODY":
                notes.append("request.body: backend policies only, and the size inspected is limited")
        decode = c.decode or ("urlDecodeUni" if name == "ARGS" else "")
        if decode and name != "REQUEST_FILENAME":
            x += f".{decode}()"
        if c.lower:
            x += ".lower()"
        if c.op == "rx":
            alts = [f"{x}.matches({cel_rx('(?s)' + c.arg)})"]
        elif c.op == "pm":
            chunk = []
            for w in c.arg.split():
                if chunk and len("|".join(chunk + [re.escape(w)])) > MAX_SUB_CHARS - 80:
                    alts.append(chunk); chunk = []
                chunk = chunk + [re.escape(w)]
            alts = [f"{x}.matches({cel_rx('(?i)' + '|'.join(ch))})" for ch in alts + [chunk]]
        else:
            alts = [x + {"streq": " == {}", "contains": ".contains({})", "beginswith": ".startsWith({})",
                         "endswith": ".endsWith({})"}[c.op].format(cel_str(c.arg))]
        body = " || ".join(alts)
        # Like ModSecurity: a missing header matches nothing, not even a negated operator.
        if c.neg:
            body = f"!({body})"
        if guard:
            body = f"{guard} && " + (f"({body})" if len(alts) > 1 and not c.neg else body)
        parts.append((body, len(alts) + bool(guard)))
    text = " || ".join(f"({p})" if len(parts) > 1 and (" && " in p) else p for p, _ in parts)
    return text, sum(n for _, n in parts)


def cloud_armor(rules, crs, tuning, enforce, report):
    out = []
    pre = "" if enforce else " --preview"

    def create(prio, desc, expr, tail):
        out.append(f"gcloud compute security-policies rules create $((BASE + {prio})) \"${{scope[@]}}\" --description {shlex.quote(desc[:64])} "
                   f"\\\n  --expression {shlex.quote(expr)} \\\n  {tail}")

    for i, r in enumerate(rules):
        notes = []
        try:
            if r.error:
                raise Unsupported(r.error)
            texts, total = [], 0
            for c in r.conds:
                t, n = cel_cond(c, notes)
                total += n
                texts.append(f"({t})" if len(r.conds) > 1 and " || " in t and not t.startswith("!(") else t)
            expr = " && ".join(texts)
            if total > MAX_SUB:
                raise Unsupported(f"{total} subexpressions, the limit is {MAX_SUB}: split the rule")
            if len(expr) > MAX_CHARS or any(len(s) > MAX_SUB_CHARS for s in re.split(r" (?:&&|\|\|) ", expr)):
                raise Unsupported("expression too long: split the list in more rules")
            preview = " --preview" if r.action == "pass" and not r.rate else pre
            if r.rate:
                n, sec, ban = r.rate
                iv = min(INTERVALS, key=lambda v: abs(v - sec))
                if iv != sec:
                    notes.append(f"interval {sec}s becomes {iv}s")
                if ban and ban not in BANS:
                    ban, old = min(BANS, key=lambda v: abs(v - ban)), ban
                    notes.append(f"ban of {old}s becomes {ban}s")
                if n > 10000:
                    raise Unsupported("threshold over 10000")
                act = f"rate-based-ban --ban-duration-sec {ban}" if ban else "throttle"
                tail = (f"--action {act} --rate-limit-threshold-count {n} --rate-limit-threshold-interval-sec {iv} "
                        f"\\\n  --conform-action allow --exceed-action deny-429 --enforce-on-key \"$KEY\"{preview}")
                if not r.first:
                    notes.append("placed after the rules that deny: under the threshold its action is allow")
            else:
                tail = f"--action {'allow' if r.action == 'allow' else 'deny-403'}{preview}"
                if r.action == "allow":
                    notes.append("allow ends the evaluation, also for the managed rule sets")
            # Rate rules last: their conform action (allow) would let an attack skip the deny rules.
            # Except tag kit/first: a decoy must answer before any rule that denies.
            create((0 if r.first else 800 if r.rate else 100) + i, f"{r.id} {r.msg}", expr, tail)
            report(r, "Cloud Armor", True, notes)
        except Unsupported as e:
            report(r, "Cloud Armor", False, [str(e)])
    if crs:
        for k, name in enumerate(crs["sets"]):
            opts = {"sensitivity": crs["sensitivity"]}
            gone = [t[1] for t in tuning if t[0] == "remove" and FAMILY.get(t[1] // 1000) == name]
            if gone:
                opts["opt_out_rule_ids"] = [f"owasp-crs-v042200-id{g}-{name}" for g in gone]
            create(500 + k, f"CRS {name}", f"evaluatePreconfiguredWaf('{name}-v422-stable', {str(opts)})", f"--action deny-403{pre}")
            for t in tuning:
                if t[0] == "target" and FAMILY.get(t[1] // 1000) == name:
                    m = re.fullmatch(r"!(ARGS|REQUEST_COOKIES|REQUEST_HEADERS):([\w.-]+)", t[2])
                    if m:
                        flags = {"ARGS": ["query-param", "body"], "REQUEST_COOKIES": ["cookie"], "REQUEST_HEADERS": ["header"]}[m[1]]
                        out.append(f"gcloud compute security-policies rules add-preconfig-waf-exclusion $((BASE + {500 + k})) \"${{scope[@]}}\" "
                                   f"--target-rule-set {name}-v422-stable --target-rule-ids owasp-crs-v042200-id{t[1]}-{name} "
                                   + " ".join(f"--request-{x}-to-exclude op=EQUALS,val={m[2]}" for x in flags))
    for t in tuning:
        fam = FAMILY.get(t[1] // 1000)
        ok = bool(crs) and fam in crs["sets"] and (t[0] == "remove" or bool(re.fullmatch(r"!(ARGS|REQUEST_COOKIES|REQUEST_HEADERS):[\w.-]+", t[2])))
        report(Rule(t[1], f"tuning {t[0]} {t[2] or ''}", "", where=t[3]), "Cloud Armor", ok, [] if ok else ["no matching rule set or target"])
    head = """#!/usr/bin/env bash
# Generated by tools/convert.py: change the ModSecurity rules, not this file.
#   PROJECT=p POLICY=existing-policy [REGION=r] [BASE=5000] [KEY=ip] ./cloud-armor.sh
set -euo pipefail
: "${PROJECT:?}" "${POLICY:?}"
BASE=${BASE:-5000}; KEY=${KEY:-ip}
scope=(--project "$PROJECT" --security-policy "$POLICY"); [ -z "${REGION:-}" ] || scope+=(--region "$REGION")
"""
    return head + "\n" + "\n\n".join(out) + "\n"


FAMILY = {913: "scannerdetection", 911: "methodenforcement", 921: "protocolattack", 930: "lfi", 931: "rfi", 932: "rce", 933: "php",
          934: "generic", 941: "xss", 942: "sqli", 943: "sessionfixation", 944: "java"}

# ---------- Alibaba Cloud WAF 3.0 ----------

ALI_HEADERS = {"user-agent": "User-Agent", "referer": "Referer", "content-type": "Content-Type", "cookie": "Cookie",
               "x-forwarded-for": "X-Forwarded-For", "host": "Host", "content-length": "Content-Length"}


def ali_keys(name, sel):
    """Each entry becomes a rule of its own: the conditions of one rule are joined with AND."""
    if name == "REQUEST_HEADERS":
        k = ALI_HEADERS.get(sel.lower())
        return [{"key": k}] if k else [{"key": "Header", "subKey": sel}]
    if name == "ARGS":
        return [{"key": "Query-Arg", "subKey": sel}, {"key": "Post-Arg", "subKey": sel}] if sel else [{"key": "Params"}, {"key": "Post-Body"}]
    if name == "REQUEST_COOKIES":
        return [{"key": "Cookie-Exact", "subKey": sel}]
    return [{"key": {"REQUEST_URI": "URL", "REQUEST_FILENAME": "URLPath", "QUERY_STRING": "Params", "REQUEST_METHOD": "Http-Method",
                     "REMOTE_ADDR": "IP", "REQUEST_BODY": "Post-Body"}[name]}]


def ali_cond(c, notes):
    """Return (list of alternatives, each a list of conditions)."""
    if c.neg and any(n == "ARGS" for n, _ in c.variables):
        raise Unsupported("negated operator on ARGS")
    if c.lower and c.op in ("streq", "contains", "beginswith", "endswith"):
        rx = re.escape(c.arg)
        c = Cond(c.variables, "rx", "(?i)" + {"streq": f"^{rx}$", "contains": rx, "beginswith": f"^{rx}", "endswith": f"{rx}$"}[c.op], c.neg, True, c.decode)
    op, vals = c.op, c.arg
    lit = literals(c.arg) if op == "rx" else None
    if lit:
        if any("," in v for v in lit[0]):
            raise Unsupported("comma in a value: it separates the values")
        table, vals = ("match-one", "all-not-match"), ",".join(lit[0])
        ci = lit[1]
    else:
        table = {"rx": ("regex", "not-regex"), "pm": ("contain-one", "all-not-contain"), "streq": ("eq", "ne"),
                 "contains": ("contain", "not-contain"), "beginswith": ("prefix-match", None), "endswith": ("suffix-match", None),
                 "ipmatch": ("contain", "not-contain")}[op]
        ci = op == "pm" or op == "rx" and "(?i" in c.arg
        if op == "pm":
            if "," in vals:
                raise Unsupported("comma in a value: it separates the values")
            vals = ",".join(vals.split())
        elif op == "rx":
            notes.append("regex: depends on the edition")
    if ci and table[0] != "regex":
        notes.append("case: the docs do not say if the match ignores it, check with DryRun and a test request")
    if c.decode or any(v[0] in ("REQUEST_FILENAME", "ARGS") for v in c.variables):
        notes.append("URL decoding: not documented, test an encoded request")
    o = table[1 if c.neg else 0]
    if o is None:
        raise Unsupported(f"negated @{op}")
    if op == "ipmatch" and any(v[0] != "REMOTE_ADDR" for v in c.variables) or op != "ipmatch" and any(v[0] == "REMOTE_ADDR" for v in c.variables):
        raise Unsupported("REMOTE_ADDR and @ipMatch go together")
    keys = [k for v in c.variables for k in ali_keys(*v)]
    out = [[{**k, "opValue": o, "values": vals}] for k in keys]
    if c.neg:   # like ModSecurity: a missing header matches nothing
        for k, conds in zip(keys, out):
            if k["key"] not in ("URL", "URLPath", "Params", "Http-Method", "IP", "Post-Body"):
                conds.insert(0, {**k, "opValue": "exists", "values": ""})
                notes.append("operator exists: check in the console that this field accepts it")
    return out


def alibaba(rules, crs, tuning, enforce, report):
    acl, white = [], []
    for r in rules:
        notes = []
        try:
            if r.error:
                raise Unsupported(r.error)
            alts = [[]]
            for c in r.conds:
                alts = [a + b for a in alts for b in ali_cond(c, notes)]
            if any(len(a) > 5 for a in alts):
                raise Unsupported("more than 5 conditions")
            if len(alts) > 1:
                notes.append(f"becomes {len(alts)} rules" + (", each with its own counter" if r.rate else ""))
            for k, conds in enumerate(alts):
                name = f"kit_{r.id}" + (f"_{k + 1}" if len(alts) > 1 else "")
                if r.action == "allow":
                    white.append({"name": name, "status": 1, "conditions": conds, "tags": ["waf"]})
                    continue
                rule = {"name": name, "status": 1, "action": "block" if enforce and (r.action == "deny" or r.rate) else "monitor",
                        "conditions": conds, "ccStatus": 0}
                if r.rate:
                    n, sec, ban = r.rate
                    if sec > 1800 or ban and not 60 <= ban <= 86400:
                        raise Unsupported("interval over 1800s or ban outside 60-86400s")
                    rule.update(ccStatus=1, effect="service" if ban else "rule",
                                ratelimit={"target": "remote_addr", "interval": sec, "threshold": n, "ttl": ban or 60})
                    if r.first:
                        notes.append("check that no other module blocks these paths before the decoy answers")
                    if not ban:
                        notes.append("no pure throttle: a block of 60s, on this rule only")
                acl.append(rule)
            report(r, "Alibaba", True, notes)
        except Unsupported as e:
            report(r, "Alibaba", False, [str(e)])
    if crs:
        report(Rule(0, "managed rule sets", "", where="#@crs"), "Alibaba", False,
               ["enable the core protection rules in the console: Alibaba has its own sets, without CRS ids"])
    for t in tuning:
        report(Rule(t[1], f"tuning {t[0]} {t[2] or ''}", "", where=t[3]), "Alibaba", False, ["the CRS ids do not exist there: make a whitelist by hand"])
    return {"custom_acl.json": acl, "whitelist.json": white}


# ---------- regexes that are only a list of values ----------

def finite(rx, most):
    """The regex as a list: (values, ignores case, tied to the start, tied to the end), or None if it is not a short list."""
    P = re._parser
    try:
        tree = P.parse(rx)
    except re.error:
        return None
    flags, tree = tree.state.flags, list(tree)
    if flags & (re.M | re.X):
        return None
    start = bool(tree) and tree[0] == (P.AT, P.AT_BEGINNING)
    end = bool(tree) and tree[-1] == (P.AT, P.AT_END)
    tree = tree[start:len(tree) - end]

    def seq(items):
        out = [""]
        for op, a in items:
            if op is P.LITERAL:
                alt = [chr(a)]
            elif op is P.IN and all(o in (P.LITERAL, P.RANGE) for o, _ in a):
                alt = [c for o, v in a for c in ([chr(v)] if o is P.LITERAL else map(chr, range(v[0], min(v[1], v[0] + most) + 1)))]
            elif op is P.BRANCH:
                alt = [v for b in a[1] for v in seq(b)]
            elif op is P.SUBPATTERN and not a[1] and not a[2]:
                alt = seq(a[3])
            elif op is P.MAX_REPEAT and a[:2] == (0, 1):
                alt = ["", *seq(a[2])]
            else:
                raise ValueError
            out = [x + y for x in out for y in alt]
            if len(out) > most:
                raise ValueError
        return out
    try:
        vals = list(dict.fromkeys(seq(tree)))
    except ValueError:
        return None
    if not all(vals) or not all(v.isprintable() and v.isascii() for v in vals):
        return None
    if flags & re.I:
        vals = list(dict.fromkeys(v.lower() for v in vals))
    if not start and not end:
        vals = [v for v in vals if not any(w != v and w in v for w in vals)]
    return vals, bool(flags & re.I), start, end


# ---------- Azure WAF: Application Gateway and Front Door ----------

AZ_VALUES, AZ_CHARS, AZ_RULES, FD_REGEX_RULES = 10, 256, 100, 5
AZ_HOST = "^(?:https?://[^/?]+)?"      # the docs show the URI both with the host and without it: accept both


def tokens(rx):
    """Pieces of a regex: an escape, a whole class, or one character."""
    return re.findall(r"\\x[0-9a-fA-F]{2}|\\.|\[\^?\]?(?:\\.|[^\]\\])*\]|\(\?:|\(\?i\)|\(\?s\)|.", rx, re.S)


def branches(toks):
    """Split at the | that are outside every group."""
    out, depth = [[]], 0
    for t in toks:
        depth += (t in ("(", "(?:")) - (t == ")")
        if t == "|" and not depth:
            out.append([])
        else:
            out[-1].append(t)
    return out


def uri_regex(rx):
    """A regex on the path, rewritten for the whole URI: it must not run into the query string."""
    ci, t = rx.startswith("(?i)"), tokens(rx.removeprefix("(?i)"))
    start, end = t[:1] == ["^"], t[-1:] == ["$"]
    if len(branches(t)) > 1:
        start = end = False
    t = t[start:len(t) - end]
    if "^" in t or "$" in t or {"\\S", "\\W", "\\D"} & set(t):
        raise Unsupported("Azure has no variable for the path alone, and this regex cannot be rewritten for the URI")
    t = ["[^?]" if x == "." else "[^?" + x[2:] if x.startswith("[^") else x for x in t]
    body = "".join(t) if len(branches(t)) == 1 else "(?:" + "".join(t) + ")"
    return ("(?i)" if ci else "") + AZ_HOST + ("" if start else "(?:/[^?]*)?") + body + (r"(?:\?|$)" if end else "")


def split_regex(rx, limit):
    """The same regex as several shorter ones, any of which may match: the alternatives of one group are shared out."""
    if len(rx) <= limit:
        return [rx]
    t, best = tokens(rx), None
    for i, x in enumerate(t):
        if x not in ("(", "(?:"):
            continue
        if sum(y in ("(", "(?:") for y in t[:i]) != t[:i].count(")"):
            continue                                   # inside another group
        depth, j = 1, i
        while depth:
            j += 1
            depth += (t[j] in ("(", "(?:")) - (t[j] == ")")
        if j + 1 < len(t) and t[j + 1] in ("*", "+", "?", "{") or len(branches(t)) > 1:
            continue
        head, tail, out, now = "".join(t[:i]) + "(?:", ")" + "".join(t[j + 1:]), [], []
        for b in ("".join(b) for b in branches(t[i + 1:j])):
            if now and len(head + "|".join([*now, b]) + tail) > limit:
                out.append(head + "|".join(now) + tail); now = []
            now.append(b)
        out.append(head + "|".join(now) + tail)
        if max(map(len, out)) <= limit and (best is None or len(out) < len(best)):
            best = out
    if best is None:
        raise Unsupported(f"regex over {limit} characters, and it cannot be split")
    return best


def az_cond(c, notes, fd):
    """Alternatives, each a list of conditions joined with AND."""
    if c.neg and any(n == "ARGS" for n, _ in c.variables):
        raise Unsupported("negated operator on ARGS")
    variables, alts = list(c.variables), []
    lit = finite(c.arg, 40 if fd else AZ_VALUES) if c.op == "rx" else None
    anchors = c.op == "rx" and ({"^", "$"} & set(tokens(c.arg)))
    if {("REQUEST_FILENAME", None), ("QUERY_STRING", None)} <= set(variables) and not c.neg and c.op in ("rx", "contains", "pm") and not anchors:
        variables = [("WHOLE_URI", None)] + [v for v in variables if v[0] not in ("REQUEST_FILENAME", "QUERY_STRING")]
        notes.append("path and query are one variable: the query is decoded too")
    for name, sel in [x for v in variables for x in ([("QUERY_STRING", None), ("REQUEST_BODY", None)] if v == ("ARGS", None) else [v])]:
        if name == "ARGS":
            raise Unsupported("a single parameter: write it on QUERY_STRING with a regex")
        if (name == "REMOTE_ADDR") != (c.op == "ipmatch"):
            raise Unsupported("REMOTE_ADDR and @ipMatch go together")
        op, vals, trans = c.op, [c.arg], ["Lowercase"] if c.lower else []
        if c.decode or name in ("REQUEST_FILENAME", "WHOLE_URI") or ("ARGS", None) in c.variables:
            trans.append("UrlDecode")
        if op == "ipmatch":
            op, vals = "IPMatch", [n.strip() for n in c.arg.split(",")]
        elif op == "rx" and c.arg == "." and name == "REQUEST_HEADERS" and fd:
            op, vals = "GreaterThanOrEqual", ["1"]     # a size: it saves one of the few regexes
            notes.append("header present: written as a size of 1 or more, test it")
        else:
            if name in ("REQUEST_FILENAME", "REQUEST_URI") and op in ("streq", "beginswith", "endswith") or name == "QUERY_STRING" and op in ("streq", "beginswith"):
                rx = re.escape(c.arg)
                op, vals = "rx", [{"streq": f"^{rx}$", "beginswith": f"^{rx}", "endswith": f"{rx}$"}[op]]
                here = None
            else:
                here = lit
            if op == "contains" and name == "REQUEST_FILENAME":
                op, vals, here = "rx", [re.escape(c.arg)], None
            if op == "pm":
                op, vals = "Contains", c.arg.lower().split()
                trans = ["Lowercase", *[t for t in trans if t != "Lowercase"]]
                if name == "REQUEST_FILENAME":
                    op, vals = "rx", ["(?i)(?:" + "|".join(map(re.escape, vals)) + ")"]
            elif op == "rx" and here and name != "REQUEST_FILENAME" and not (name in ("QUERY_STRING", "REQUEST_URI") and (here[2] or here[3])):
                vals, ci, a, z = here
                op = {(0, 0): "Contains", (1, 0): "BeginsWith", (0, 1): "EndsWith", (1, 1): "Equal"}[a, z]
                if ci and "Lowercase" not in trans:
                    trans.insert(0, "Lowercase")
            if op == "rx":
                rx = vals[0]
                if name == "REQUEST_FILENAME":
                    rx = uri_regex(rx)
                elif name in ("QUERY_STRING", "REQUEST_URI"):
                    ci = "(?i)" if rx.startswith("(?i)") else ""
                    if rx.removeprefix("(?i)").startswith("^"):
                        rx = ci + (r"^\??" if name == "QUERY_STRING" else AZ_HOST) + rx.removeprefix("(?i)")[1:]
                op, vals = "Regex", split_regex(rx, AZ_CHARS)
            op = {"streq": "Equal", "contains": "Contains", "beginswith": "BeginsWith", "endswith": "EndsWith"}.get(op, op)
        if name == "REQUEST_METHOD" and {"TRACE", "TRACK"} & set(vals):
            notes.append("TRACE and TRACK are not in the documented list of methods: test them")
        if name == "REQUEST_BODY":
            notes.append("body: only for the documented content types and up to the inspection limit, test a login in JSON")
        if any(len(v) > AZ_CHARS for v in vals):
            raise Unsupported(f"a value over {AZ_CHARS} characters")
        if len(vals) > AZ_VALUES and op == "IPMatch":
            size = 600
        else:
            size = AZ_VALUES
        var = {"REQUEST_FILENAME": "RequestUri", "WHOLE_URI": "RequestUri", "REQUEST_URI": "RequestUri", "QUERY_STRING": "QueryString", "REQUEST_METHOD": "RequestMethod", "REQUEST_BODY": "RequestBody",
               "REMOTE_ADDR": "SocketAddr" if fd else "RemoteAddr", "REQUEST_HEADERS": "RequestHeader" if fd else "RequestHeaders", "REQUEST_COOKIES": "Cookies" if fd else "RequestCookies"}[name]
        made = [{"var": var, "sel": sel, "op": op, "vals": vals[i:i + size], "neg": c.neg, "trans": trans} for i in range(0, len(vals), size)]
        if c.neg:          # none of the values; and like ModSecurity, a missing header matches nothing
            if sel:
                made.insert(0, {"var": var, "sel": sel, "op": "GreaterThanOrEqual" if fd else "Any", "vals": ["1"] if fd else [], "neg": False, "trans": []})
                notes.append("header present and different: test a request without the header")
            alts.append(made)
        else:
            alts += [[m] for m in made]
    return alts


def azure(rules, crs, tuning, enforce, report, fd):
    platform, out, regexes = "Azure Front Door" if fd else "Azure App Gateway", [], 0
    for r in sorted(rules, key=lambda r: not r.first):
        notes = []
        try:
            if r.error:
                raise Unsupported(r.error)
            alts = [[]]
            for c in r.conds:
                alts = [a + b for a in alts for b in az_cond(c, notes, fd)]
            if any(len(a) > 10 for a in alts):
                raise Unsupported("more than 10 conditions")
            need = sum(any(m["op"] == "Regex" for m in a) for a in alts)
            if fd and regexes + need > FD_REGEX_RULES:
                raise Unsupported(f"needs {need} rules with a regex: a Front Door policy holds {FD_REGEX_RULES}, and {regexes} are taken")
            if len(out) + len(alts) > AZ_RULES:
                raise Unsupported(f"a policy holds {AZ_RULES} custom rules")
            if len(alts) > 1:
                notes.append(f"becomes {len(alts)} rules" + (", each with its own counter" if r.rate else ""))
            if r.rate:
                n, sec, ban = r.rate
                minutes = 1 if sec <= 180 else 5
                if sec != minutes * 60:
                    notes.append(f"interval {sec}s becomes {minutes * 60}s")
                notes.append("no ban time: the block lasts for the rest of the interval" + (", and each edge location counts alone" if fd else ""))
            regexes += need
            for k, conds in enumerate(alts):
                rule = {"name": f"kit{r.id}" + (f"x{k + 1}" if len(alts) > 1 else ""), "priority": len(out) + 1, "ruleType": "RateLimitRule" if r.rate else "MatchRule",
                        "action": "Allow" if r.action == "allow" else "Block" if enforce and (r.action == "deny" or r.rate) else "Log"}
                vals = lambda m: ["[" + v if v.startswith("[") else v for v in m["vals"]]     # ARM reads a leading [ as an expression
                if fd:
                    rule |= {"enabledState": "Enabled", "matchConditions": [{"matchVariable": m["var"], "selector": m["sel"], "operator": {"Regex": "RegEx"}.get(m["op"], m["op"]), "negateCondition": m["neg"],
                                                                            "matchValue": vals(m), "transforms": m["trans"]} for m in conds]}
                    if r.rate:
                        rule |= {"rateLimitDurationInMinutes": minutes, "rateLimitThreshold": n}
                else:
                    # negationConditon: the name in the API is spelled like this.
                    rule |= {"state": "Enabled", "matchConditions": [{"matchVariables": [{"variableName": m["var"], **({"selector": m["sel"]} if m["sel"] else {})}], "operator": m["op"], "negationConditon": m["neg"],
                                                                     "matchValues": vals(m), "transforms": m["trans"]} for m in conds]}
                    if r.rate:
                        rule |= {"rateLimitDuration": "OneMin" if minutes == 1 else "FiveMins", "rateLimitThreshold": n, "groupByUserSession": [{"groupByVariables": [{"variableName": "ClientAddr"}]}]}
                out.append(rule)
            report(r, platform, True, notes)
        except Unsupported as e:
            report(r, platform, False, [str(e)])
    if crs:
        report(Rule(0, "managed rule sets", "", where="#@crs"), platform, True, ["the Default Rule Set 2.2 as a whole, with its own paranoia level" + (": Front Door Premium only" if fd else "")])
    for t in tuning:
        report(Rule(t[1], f"tuning {t[0]} {t[2] or ''}", "", where=t[3]), platform, False, ["the Default Rule Set is not the CRS: make the exclusion by hand"])
    managed = [{"ruleSetType": "Microsoft_DefaultRuleSet", "ruleSetVersion": "2.2", **({"ruleSetAction": "Block"} if fd else {})}]
    mode = "Prevention" if enforce else "Detection"
    params = {"policyName": {"type": "string", "defaultValue": "kitwaf"}, "mode": {"type": "string", "defaultValue": mode, "allowedValues": ["Detection", "Prevention"]}}
    if fd:
        params["sku"] = {"type": "string", "defaultValue": "Premium_AzureFrontDoor", "allowedValues": ["Premium_AzureFrontDoor", "Standard_AzureFrontDoor"]}
        res = {"type": "Microsoft.Network/FrontDoorWebApplicationFirewallPolicies", "apiVersion": "2026-04-01", "name": "[parameters('policyName')]", "location": "Global", "sku": {"name": "[parameters('sku')]"},
               "properties": {"policySettings": {"enabledState": "Enabled", "mode": "[parameters('mode')]", "requestBodyCheck": "Enabled"}, "customRules": {"rules": out},
                              "managedRules": {"managedRuleSets": f"[if(equals(parameters('sku'), 'Premium_AzureFrontDoor'), json('{json.dumps(managed)}'), json('[]'))]"}}}
    else:
        params["location"] = {"type": "string", "defaultValue": "[resourceGroup().location]"}
        res = {"type": "Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies", "apiVersion": "2026-05-01", "name": "[parameters('policyName')]", "location": "[parameters('location')]",
               "properties": {"policySettings": {"state": "Enabled", "mode": "[parameters('mode')]", "requestBodyCheck": True}, "customRules": out, "managedRules": {"managedRuleSets": managed}}}
    return {"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#", "contentVersion": "1.0.0.0", "parameters": params, "resources": [res]}


# ---------- Cloudflare ----------

CF_PERIODS = [10, 15, 20, 30, 40, 45, 60, 90, 120, 180, 240, 300, 480, 600, 900, 1200, 1800, 2400, 3600]
CF_BANS = [*CF_PERIODS, 86400]


def cf_str(s, raw=False):
    if not s.isprintable():
        raise Unsupported("control character in a value")
    if not raw and not set(s) & set('"\\'):
        return f'"{s}"'
    n = "#" * next(n for n in range(9) if '"' + "#" * n not in s)
    return f'r{n}"{s}"{n}'


def cf_cond(c, notes):
    if c.neg and any(n == "ARGS" for n, _ in c.variables):
        raise Unsupported("negated operator on ARGS")
    parts = []
    for name, sel in [x for v in c.variables for x in ([("QUERY_STRING", None), ("REQUEST_BODY", None)] if v == ("ARGS", None) else [v])]:
        if name == "ARGS":
            raise Unsupported("a single parameter: write it on QUERY_STRING with a regex")
        if (name == "REMOTE_ADDR") != (c.op == "ipmatch"):
            raise Unsupported("REMOTE_ADDR and @ipMatch go together")
        if name == "REMOTE_ADDR":
            t = "ip.src in {" + " ".join(n.strip() for n in c.arg.split(",")) + "}"
            parts.append(f"not ({t})" if c.neg else t)
            continue
        many, guard = False, ""
        if name == "REQUEST_HEADERS" and sel.lower() == "user-agent":
            x, guard = "http.user_agent", 'http.user_agent ne ""'
        elif name in ("REQUEST_HEADERS", "REQUEST_COOKIES"):
            field, many = ("headers", True) if name == "REQUEST_HEADERS" else ("cookies", True)
            x = f"http.request.{field}[{cf_str(sel.lower() if field == 'headers' else sel)}][*]"
            guard = f"len({x[:-3]}) gt 0"
            if field == "cookies":
                notes.append("cookies: not on the Free plan")
        else:
            x = {"REQUEST_URI": "http.request.uri", "REQUEST_FILENAME": "url_decode(http.request.uri.path)", "QUERY_STRING": "http.request.uri.query", "REQUEST_METHOD": "http.request.method",
                 "REQUEST_BODY": "http.request.body.raw"}[name]
            if name == "REQUEST_BODY":
                notes.append("body: Enterprise with Advanced application security, and only its first part")
        star = "[*]" if many else ""
        if (c.decode or ("ARGS", None) in c.variables) and name != "REQUEST_FILENAME":
            x = f"url_decode({x}{', ' + chr(34) + 'u' + chr(34) if c.decode == 'urlDecodeUni' else ''}){star}"
        lower = lambda: x if x.startswith("lower(") else f"lower({x}){star}"
        if c.lower:
            x = lower()
        wild = lambda v: v.replace("\\", "\\\\").replace("*", "\\*")
        lit = finite(c.arg, 40) if c.op == "rx" else None
        if lit and len(lit[0]) * len(x) + sum(map(len, lit[0])) > 1500:
            lit = None                                 # a regex is shorter: an expression has 4096 characters
        if c.op == "rx" and c.arg == "." and many:
            alts = [f'{x} ne ""']
        elif c.op == "pm" or lit:
            vals, ci, a, z = lit or (c.arg.lower().split(), True, False, False)
            x = lower() if ci else x
            if a and z:
                alts = [x + " in {" + " ".join(map(cf_str, vals)) + "}"]
            elif a or z:
                alts = [f"{x} strict wildcard {cf_str(('' if a else '*') + wild(v) + ('' if z else '*'))}" for v in vals]
            else:
                alts = [f"{x} contains {cf_str(v)}" for v in vals]
        elif c.op == "rx":
            alts = [f"{x} matches {cf_str(c.arg, True)}"]
            notes.append("regex: Business or Enterprise plan")
        else:
            alts = [x + {"streq": f" eq {cf_str(c.arg)}", "contains": f" contains {cf_str(c.arg)}"}.get(c.op) if c.op in ("streq", "contains")
                    else f"{x} strict wildcard {cf_str(('*' if c.op == 'endswith' else '') + wild(c.arg) + ('*' if c.op == 'beginswith' else ''))}"]
        if many:
            alts = [f"any({t})" for t in alts]
        t = " or ".join(alts)
        if c.neg:
            t = f"not ({t})"
            t = f"({guard} and {t})" if guard else t
        parts.append(t)
    return " or ".join(parts)


def cloudflare(rules, crs, tuning, enforce, report):
    out = {"http_request_firewall_custom": [], "http_ratelimit": []}
    for r in sorted(rules, key=lambda r: not r.first):
        notes = []
        try:
            if r.error:
                raise Unsupported(r.error)
            texts = [cf_cond(c, notes) for c in r.conds]
            expr = " and ".join(f"({t})" if len(texts) > 1 else t for t in texts)
            if len(expr) > 4096 or expr.count(" matches ") > 64:
                raise Unsupported("over 4096 characters or 64 regexes: split the rule")
            deny = enforce and (r.action == "deny" or r.rate)
            rule = {"description": f"kit_{r.id} {r.msg}", "expression": expr, "action": "block" if deny else "log", "enabled": True}
            if r.action == "allow":
                rule |= {"action": "skip", "action_parameters": {"ruleset": "current", "phases": ["http_ratelimit", "http_request_firewall_managed"]}}
            elif not deny:
                notes.append("action log: Enterprise only, on another plan leave the rule out or choose a challenge")
            if r.rate:
                n, sec, ban = r.rate
                period, hold = min(CF_PERIODS, key=lambda v: abs(v - sec)), ban and min(CF_BANS, key=lambda v: abs(v - ban))
                if period != sec:
                    notes.append(f"interval {sec}s becomes {period}s")
                if hold != ban:
                    notes.append(f"ban of {ban}s becomes {hold}s")
                if not ban:
                    notes.append("throttle: Enterprise only")
                notes.append("each data center counts alone; the longest interval and ban depend on the plan")
                rule["ratelimit"] = {"characteristics": ["cf.colo.id", "ip.src"], "period": period, "requests_per_period": n, "mitigation_timeout": hold}
            out["http_ratelimit" if r.rate else "http_request_firewall_custom"].append(rule)
            report(r, "Cloudflare", True, notes)
        except Unsupported as e:
            report(r, "Cloudflare", False, [str(e)])
    if crs:
        report(Rule(0, "managed rule sets", "", where="#@crs"), "Cloudflare", False, ["turn on the Cloudflare Managed Ruleset and the OWASP Core Ruleset in the dashboard"])
    for t in tuning:
        report(Rule(t[1], f"tuning {t[0]} {t[2] or ''}", "", where=t[3]), "Cloudflare", False, ["make an exception for the managed rule set by hand"])
    return out


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("rules", nargs="+", type=Path)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--enforce", action="store_true")
    p.add_argument("--partial", action="store_true")
    a = p.parse_args()
    rules, crs, tuning = parse(a.rules)
    rows, manual = [], 0

    def report(r, platform, ok, notes):
        nonlocal manual
        manual += not ok
        notes = "; ".join(dict.fromkeys(notes)).replace("|", "\\|")
        rows.append(f"| {r.id or '-'} | {r.msg} | {r.where} | {platform} | {'yes' if ok and not notes else 'yes, check' if ok else '**NO**'} | {notes} |")

    a.out.mkdir(parents=True, exist_ok=True)
    sh = a.out / "cloud-armor.sh"
    sh.write_text(cloud_armor(rules, crs, tuning, a.enforce, report))
    sh.chmod(0o755)
    (a.out / "alibaba").mkdir(exist_ok=True)
    for name, body in alibaba(rules, crs, tuning, a.enforce, report).items():
        (a.out / "alibaba" / name).write_text(json.dumps(body, indent=2) + "\n")
    (a.out / "azure").mkdir(exist_ok=True)
    for name, fd in (("application-gateway", False), ("front-door", True)):
        (a.out / f"azure/{name}.json").write_text(json.dumps(azure(rules, crs, tuning, a.enforce, report, fd), indent=2) + "\n")
    (a.out / "cloudflare").mkdir(exist_ok=True)
    (a.out / "cloudflare/rules.json").write_text(json.dumps(cloudflare(rules, crs, tuning, a.enforce, report), indent=2) + "\n")
    (a.out / "report.md").write_text("| Rule | Message | Source | Platform | Converted | Notes |\n|---|---|---|---|---|---|\n" + "\n".join(rows) + "\n")
    print(f"{len(rules)} rules, {manual} entries need work by hand: {a.out / 'report.md'}")
    return 1 if manual and not a.partial else 0


if __name__ == "__main__":
    sys.exit(main())
