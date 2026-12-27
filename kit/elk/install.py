#!/usr/bin/env python3
"""Install the ingest pipelines and the detection rules. Run it again to update them.

  ES_URL=http://127.0.0.1:9200 KIBANA_URL=http://127.0.0.1:5601 ES_USER=elastic ES_PASSWORD=... ./install.py
  ./install.py --print      only print the rules

Decoys, thresholds, interval and excluded addresses come from site.json, made by tools/build.py.
Set DECOY_NAMESPACE to the namespace of the decoy Secret. INTERVAL wins over site.json.
"""
import base64, json, os, re, sys, urllib.error, urllib.request
from pathlib import Path

here = Path(__file__).resolve().parent
SITE = json.loads((here / "site.json").read_text())
paths, TH = SITE["decoys"], SITE["thresholds"]
NS = os.environ.get("DECOY_NAMESPACE", "decoy-secrets")
INTERVAL = os.environ.get("INTERVAL", SITE["interval"])
EXCLUDE = SITE["exclude_ips"]
MISSING = SITE["missing_status"]   # what this application answers to an unknown path
WEB = ["logs-gateway-*"]
VIA_GATEWAY = " and not decoy.ip_source: xff" if SITE["decoys_behind_nginx"] else ""
# Case-insensitive on purpose, like the nginx location.
DECOY_KQL = " or ".join(f'url.path: "{p}"' for p in paths)
DECOY_EQL = ", ".join(f'"{p}", "{p}/"' for p in paths)
# Pages that print the configuration, the environment or the memory of a process. No public client needs them.
DIAG = ["/env", "/metrics", "/actuator", "/actuator/env", "/actuator/configprops", "/actuator/heapdump", "/actuator/threaddump",
        "/actuator/prometheus", "/heapdump", "/configprops", "/debug/vars", "/debug/pprof", "/server-status", "/phpinfo.php"]
# With the honeypot on they are decoys, with an alert of their own.
DIAG_KQL = " or ".join(f'url.path: ("{p}" or "{p}/")' for p in DIAG if p not in paths) or "url.path: \"\""
not_ip = " and not source.ip: (" + " or ".join(f'"{i}"' for i in EXCLUDE) + ")" if EXCLUDE else ""
AI_KQL = " or ".join(f'"{d}"' for d in SITE["ai_services"])
AI_CLIENTS = " and not host.name: (" + " or ".join(f'"{h}"' for h in SITE["ai_clients"]) + ")" if SITE["ai_clients"] else ""
# Scripts that the site does not have, anywhere; those that it has, only in the folders for files.
SCRIPT_KQL = " or ".join([f"url.path: *.{e}" for e in SITE["scripts"]["foreign"]]
                         + [f"url.path: */{d}/*.{e}" for e in SITE["scripts"]["own"] for d in ("upload", "uploads", "media", "files", "images", "img", "static", "assets", "tmp", "cache")])
eql_not = "".join(f' and source.ip != "{i}"' for i in EXCLUDE)
esql_not = "".join(f' | WHERE source.ip != TO_IP("{i}")' for i in EXCLUDE)


def rule(rid, name, risk, desc, since, **kw):
    sev = "critical" if risk >= 90 else "high" if risk >= 70 else "medium" if risk >= 45 else "low"
    return {"rule_id": "agent-defense-" + rid, "name": name, "description": desc, "risk_score": risk, "severity": sev,
            "interval": INTERVAL, "from": "now-" + since, "enabled": True, "tags": ["agent-defense"], "author": ["agent-defense"], **kw}


def esql(query):
    # Only clients seen since the last run: else a day-long window repeats the alert at every run.
    n, unit = int(INTERVAL[:-1]), {"m": "minutes", "h": "hours"}[INTERVAL[-1]]
    query = query.replace(" BY source.ip", ", last_seen = MAX(@timestamp) BY source.ip") + f" AND last_seen > NOW() - {n} {unit} - 30 seconds"
    return {"type": "esql", "language": "esql", "query": query}


def spread(paths, query):
    # Different paths from one client. Elastic leaves out what an earlier alert of a threshold rule already counted: the next
    # alert needs as many paths again. An ES|QL rule would alert at every run while the client is active. Works with the Basic license.
    return {"type": "threshold", "language": "kuery", "index": WEB, "query": query,
            "threshold": {"field": ["source.ip"], "value": 1, "cardinality": [{"field": "url.path", "value": paths}]}}


def rhythm():
    # Judges each quarter of an hour once, a minute after its end: one alert per client and quarter. The 10 seconds cover a late run and can, rarely, give a second alert.
    # Idea and numbers from ThreatDefence/agentic-attack-detections (MIT, see THIRD_PARTY.md).
    n, unit = int(INTERVAL[:-1]), {"m": "minutes", "h": "hours"}[INTERVAL[-1]]
    return {"type": "esql", "language": "esql", "query": f'''FROM logs-gateway-* | WHERE event.dataset == "gateway"{esql_not}
| EVAL path = TO_LOWER(url.path), quarter = DATE_TRUNC(15 minutes, @timestamp), second = DATE_TRUNC(1 second, @timestamp), no_referer = CASE(COALESCE(http.request.referrer, "") IN ("", "-"), 1, 0)
| EVAL asset = CASE(path RLIKE """.*\\.(js|mjs|css|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|map)""", 1, 0), api = CASE(path RLIKE """.*/(openapi|swagger|api-docs|graphql|graphiql).*""", 1, 0)
| EVAL discovery = CASE(api == 1 OR path IN ("/robots.txt", "/sitemap.xml"), path, NULL)
| STATS requests = COUNT(*), paths = COUNT_DISTINCT(path), active_seconds = COUNT_DISTINCT(second), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp), assets = SUM(asset),
    without_referer = SUM(no_referer), sites = VALUES(host.name), discovery_paths = COUNT_DISTINCT(discovery), api_paths = SUM(api), agents = VALUES(user_agent.original) BY source.ip, quarter
| EVAL span_seconds = DATE_DIFF("second", first_seen, last_seen), judged_at = quarter + 16 minutes
| EVAL pauses = paths >= 10 AND active_seconds >= 6 AND active_seconds * 2 <= span_seconds AND without_referer * 10 > requests * 9, reads_api = discovery_paths >= 3 AND api_paths >= 1 AND assets == 0
| WHERE (pauses OR reads_api) AND judged_at <= NOW() AND judged_at > NOW() - {n} {unit} - 10 seconds'''}


def sequential(n_records):
    # A record is a path with a number, or a query with an id. Each quarter is judged once, as in rhythm().
    n, unit = int(INTERVAL[:-1]), {"m": "minutes", "h": "hours"}[INTERVAL[-1]]
    return {"type": "esql", "language": "esql", "query": f'''FROM logs-gateway-* | WHERE event.dataset == "gateway" AND event.action == "served" AND http.response.status_code < 300{esql_not}
| WHERE NOT TO_LOWER(url.path) RLIKE """.*\\.(js|mjs|css|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|map|pdf)"""
| EVAL quarter = DATE_TRUNC(15 minutes, @timestamp), ids = CASE(url.query RLIKE """(.*\\&)?([A-Za-z_]|\\-)*[Ii][Dd]=[0-9]+(\\&.*)?""", url.query, "")
| EVAL record = CONCAT(url.path, "?", COALESCE(ids, "")) | EVAL shape = REPLACE(record, "[0-9]+", "N") | WHERE shape != record
| STATS records = COUNT_DISTINCT(record), agents = VALUES(user_agent.original) BY source.ip, shape, quarter | EVAL judged_at = quarter + 16 minutes
| WHERE records >= {n_records} AND judged_at <= NOW() AND judged_at > NOW() - {n} {unit} - 10 seconds'''}


def shared_secret():
    # One alert when a secret reaches 2, 5 and 10 addresses, not one for each new address. "before" is what the previous run saw.
    # The 30 seconds cover events that arrive late: they can repeat an alert once, and without them one could be lost.
    n, unit = int(INTERVAL[:-1]), {"m": "minutes", "h": "hours"}[INTERVAL[-1]]
    steps = " OR ".join(f"(addresses >= {k} AND before < {k})" for k in (2, 5, 10))
    return {"type": "esql", "language": "esql", "query": f'''FROM logs-decoy-* | WHERE event.dataset == "decoy" AND decoy.honeytoken IS NOT NULL AND decoy.honeytoken != ""{esql_not}
| STATS first_use = MIN(@timestamp), uses = COUNT(*) BY decoy.honeytoken, source.ip
| EVAL old = CASE(first_use <= NOW() - {n} {unit} - 30 seconds, 1, 0)
| STATS addresses = COUNT(*), before = SUM(old), requests = SUM(uses), sources = VALUES(source.ip), newest = MAX(first_use) BY decoy.honeytoken
| WHERE {steps}'''}


def probe(tail):
    # Lucene syntax: & and " are operators, so they are escaped. Triple quotes are raw in ES|QL.
    return r'"""(.*\&)?[^=\&]+=[0-9]+(' + tail + r')(\&.*)?"""'


rules = [
    # Threshold of 1: one alert per client and run, and not one per request.
    # A request through the gateway is in both logs, with two times: counted from the gateway only, else it alerts twice.
    # The decoy log adds the requests that did not pass the gateway (ip_source is then "peer"). Decoys that are not behind nginx: all of them.
    rule("decoy-touch", "Decoy path requested", 75, "A client asked for a path that nothing links to.", "10m",
         type="threshold", language="kuery", index=WEB + ["logs-decoy-*"], threshold={"field": ["source.ip"], "value": 1},
         query=f"((event.dataset: decoy{VIA_GATEWAY}) or (event.dataset: gateway and ({DECOY_KQL}))){not_ip}"),
    rule("diagnostic-exposed", "Diagnostic page answered to a client", 60, "A page with the environment, the metrics or the memory of a process "
         "answered 2xx: close it at the gateway. A single-page application answers 200 to any path: check the response.", "10m",
         type="threshold", language="kuery", index=WEB, threshold={"field": ["source.ip"], "value": 1},
         query=f"event.dataset: gateway and http.response.status_code >= 200 and http.response.status_code < 300 and not event.action: diverted and ({DIAG_KQL}){not_ip}"),
    rule("decoy-then-app", "Decoy, then the application", 85, "A client touched a decoy and then got twenty answers from the application.", "70m",
         type="eql", language="eql", index=WEB,
         query=f'''sequence by source.ip with maxspan=1h
  [any where event.dataset == "gateway" and url.path in~ ({DECOY_EQL}){eql_not}]
  [any where event.dataset == "gateway" and event.action == "served" and http.response.status_code < 400 and not url.path in~ ({DECOY_EQL})] with runs=20''' ),
    # The fake secrets work nowhere else, so nobody has one by chance.
    rule("honeytoken-used", "Fake secret of a decoy in use", 90, "A client sent a secret that only a decoy shows: it reads what it takes and uses it. decoy.honeytoken names it.", "10m",
         type="threshold", language="kuery", index=["logs-decoy-*"], threshold={"field": ["source.ip"], "value": 1}, query=f"event.dataset: decoy and decoy.honeytoken: *{not_ip}"),
    rule("shared-secret", "One fake secret from several addresses", 95, "The same fake secret came from two or more addresses within six hours: most likely one attacker who changes address. "
         "Everybody reads the same fake secrets, so it can also be two attackers. sources has the addresses: look at them as one case.", "6h", **shared_secret()),
    rule("sqli-sequence", "SQL injection probes in sequence", 85, "One path got a number followed by a quote, by a minus and by a double quote.", "30m",
         **esql(f'''FROM logs-gateway-* | WHERE event.dataset == "gateway"{esql_not}
| EVAL probe = CASE(url.query RLIKE {probe("%27|'")}, "quote", url.query RLIKE {probe("-|%2[Dd]")}, "minus", url.query RLIKE {probe('%22')}, "dquote", NULL)
| WHERE probe IS NOT NULL | STATS probes = COUNT_DISTINCT(probe) BY source.ip, url.path | WHERE probes == 3''')),
    rule("slow-enumeration", "Slow enumeration of missing paths", 50, f"At least {TH['slow_enumeration']} different missing or failing paths in a day, below any rate limit.", "24h",
         **spread(TH["slow_enumeration"], f"event.dataset: gateway and http.response.status_code: ({" or ".join(map(str, MISSING))}){not_ip}")),
    # Some applications answer 500, and not 404, to an unknown path: Express with an error handler does.
    rule("enumeration-burst", "Burst of missing paths from one client", 60, f"At least {TH['enumeration_burst']} different missing or failing paths in an hour. "
         "During an outage, a client that opens many pages can match.", "1h",
         **spread(TH["enumeration_burst"], f"event.dataset: gateway and http.response.status_code: ({" or ".join(map(str, MISSING))}){not_ip}")),
    # A single-page application answers 200 to any path: a rule on 404 sees nothing there.
    rule("path-spread", "Many different paths from one client", 47, f"At least {TH['path_spread']} different paths in a day, whatever the status. Tune it on your own traffic.", "24h",
         **spread(TH["path_spread"], f"event.dataset: gateway{not_ip}")),
    # An agent can change every name it sends. It still reads an answer, thinks, and then asks again.
    rule("agent-rhythm", "Client that works like an AI agent", 47, "In a quarter of an hour: ten or more paths in bursts, with pauses for at least half of the time and almost no Referer; "
         "or three or more of robots.txt, sitemap.xml and API descriptions without any page asset. Mobile apps, API clients, monitors and crawlers can match: measure it on your own traffic, "
         "never ban on this alone.", "2h", **rhythm()),
    rule("framework-signature", "Name or marker of an attack framework", 60, "A WAF signature of a known attack framework matched. The rules only watch. An unsigned token can also come from a badly made client.", "10m",
         type="threshold", language="kuery", index=WEB, threshold={"field": ["source.ip"], "value": 1}, query=f"event.dataset: waf and rule.id: (1000140 or 1000141 or 1000142 or 1000143 or 1000144){not_ip}"),
    # Nobody has these accounts: whoever tries one read a decoy, or a list that you planted.
    rule("decoy-account", "Login with a decoy account", 85, "Somebody tried to log in with a name that belongs to nobody. The names are in [decoy_accounts] of site.toml.", "10m",
         type="threshold", language="kuery", index=WEB, threshold={"field": ["source.ip"], "value": 1}, query=f"event.dataset: waf and rule.id: 1000020{not_ip}"),
    rule("spec-then-api", "API description or source map, then the API", 55, "A client read an API description or a source map, and within a minute made five API calls. "
         "Swagger UI and developers do the same: watch it where the public has no reason to read these files, and better, take them off the internet.", "10m",
         type="eql", language="eql", index=WEB,
         query=f'''sequence by source.ip with maxspan=1m
  [any where event.dataset == "gateway" and event.action == "served" and http.response.status_code < 300 and url.path regex~ """(.*/)?(openapi|swagger|api-docs)([^/]*\\.(json|ya?ml))?|.*\\.js\\.map"""{eql_not}]
  [any where event.dataset == "gateway" and event.action == "served" and url.path regex~ """/((api|rest|graphql)(/.*)?|v[0-9]+/.*)""" and not url.path regex~ """.*(openapi|swagger|api-docs).*"""] with runs=5'''),
    rule("sequential-records", "Many numbered records read by one client", 55, f"At least {TH['sequential_records']} records with the same address and another number, in a quarter of an hour. "
         "Exports, crawlers and long lists can match: set sequential_records on your own traffic.", "2h", **sequential(TH["sequential_records"])),
    rule("script-file", "Script file where none should be", 80, "A script file that the site does not have answered 2xx: it can be a web shell. An application that answers 200 to any path matches too: look at the file on the server.", "10m",
         type="threshold", language="kuery", index=WEB, threshold={"field": ["source.ip"], "value": 1},
         query=f"event.dataset: gateway and event.action: served and http.response.status_code >= 200 and http.response.status_code < 300 and ({SCRIPT_KQL}) and not ({DECOY_KQL}){not_ip}"),
    # Needs logs of outgoing traffic: DNS, proxy or firewall, with ECS fields and host.name.
    rule("ai-service-call", "A server calls an AI service", 47, "An outgoing call to the API of a language model. Normal for some systems: put them in ai_clients. From any other server, look for an intruder.", "10m",
         type="threshold", language="kuery", index=["logs-*"], threshold={"field": ["host.name"], "value": 1},
         query=f"(dns.question.name: ({AI_KQL}) or destination.domain: ({AI_KQL}) or tls.client.server_name: ({AI_KQL}) or (event.category: network and url.domain: ({AI_KQL}))){AI_CLIENTS}{not_ip}"),
    # ModSecurity also logs every 4xx and 5xx answer, without any rule: rule.id tells the two apart.
    rule("waf-pressure", "Many WAF matches from one client", 60, "At least 50 requests matched WAF rules.", "30m",
         type="threshold", language="kuery", index=WEB, threshold={"field": ["source.ip"], "value": 50}, query=f"event.dataset: waf and rule.id: *{not_ip}"),
    # 942xxx is the SQL injection family of the CRS. One match can be a name with an apostrophe.
    rule("waf-sqli", "SQL injection seen by the WAF", 75, "At least five requests matched the SQL injection rules in ten minutes. "
         "If event.action is detected, the requests reached the application: check the answers.", "10m",
         type="threshold", language="kuery", index=WEB, threshold={"field": ["source.ip"], "value": 5},
         query=f"event.dataset: waf and rule.id: 942*{not_ip}"),
    rule("declared-ua", "Client that declares itself as ARTEX", 21, "Compare with the approved assessments. The header proves nothing.", "10m",
         type="threshold", language="kuery", index=WEB, threshold={"field": ["source.ip"], "value": 1},
         query="user_agent.original: (ARTEX-Assessment* or artex-health-check or artex-proxy-check)"),
    rule("decoy-secret-read", "Decoy Secret read", 95, "Somebody read or listed Secrets in the decoy namespace.", "10m",
         type="query", language="kuery", index=["logs-k8s_audit-*"],
         query=f'k8s.resource: secrets and k8s.namespace: "{NS}" and event.action: (get or list or watch)'),
]


def call(base, method, path, body=None):
    auth = base64.b64encode(f"{os.environ.get('ES_USER', 'elastic')}:{os.environ['ES_PASSWORD']}".encode()).decode()
    req = urllib.request.Request(base + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": "Basic " + auth, "Content-Type": "application/json", "kbn-xsrf": "x"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def put_rule(kb, r):
    url, note = "/api/detection_engine/rules", ""
    code, old = call(kb, "GET", f"{url}?rule_id={r['rule_id']}")
    if code == 200 and old["type"] != r["type"]:
        # Kibana cannot change the type of a rule. Its alerts stay; actions and exceptions added by hand go with the old rule.
        if old.get("actions") or old.get("exceptions_list"):
            return 409, "its type changed, and it has actions or exceptions added by hand: note them, delete the rule, run this again", ""
        code, out = call(kb, "DELETE", f"{url}?rule_id={r['rule_id']}")
        if code != 200:
            return code, out, ""
        code, note = 404, f"replaced, was {old['type']}"
    if code not in (200, 404):
        return code, old, ""
    code, out = call(kb, "POST" if code == 404 else "PUT", url, r)
    return code, out, note


def main():
    if "--print" in sys.argv:
        print(json.dumps(rules, indent=2))
        return 0
    es, kb = os.environ["ES_URL"], os.environ["KIBANA_URL"]
    failed = 0
    for f in sorted((here / "pipelines").glob("*.json")):
        # The files keep the scripts readable, on several lines.
        body = json.loads(f.read_text(), strict=False)
        code, out = call(es, "PUT", f"/_ingest/pipeline/agent-defense-{f.stem}", body)
        failed += code != 200
        print("pipeline", f.stem, code, out.get("error", ""))
    call(kb, "POST", "/api/detection_engine/index")
    for r in rules:
        code, out, note = put_rule(kb, r)
        failed += code != 200
        print("rule", r["rule_id"], code, note if code == 200 else out)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
