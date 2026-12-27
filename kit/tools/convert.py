#!/usr/bin/env python3
"""Convert ModSecurity rules to Cloud Armor (gcloud script) and Alibaba Cloud WAF 3.0 (JSON for CreateDefenseRule).

  convert.py RULES.conf [MORE.conf ...] --out DIR [--enforce] [--partial]

Without --enforce, Cloud Armor rules are in preview and Alibaba rules only monitor.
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
    (a.out / "report.md").write_text("| Rule | Message | Source | Platform | Converted | Notes |\n|---|---|---|---|---|---|\n" + "\n".join(rows) + "\n")
    print(f"{len(rules)} rules, {manual} entries need work by hand: {a.out / 'report.md'}")
    return 1 if manual and not a.partial else 0


if __name__ == "__main__":
    sys.exit(main())
