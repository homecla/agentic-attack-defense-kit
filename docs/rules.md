# Rules

The numbers in the files are examples. "Watch" means that the rule never blocks.

## Signals that divert a client

| Signal | Effect |
|---|---|
| Decoy path | Diverted |
| Fake secret in a header or in the query | Diverted from that first request: the application never sees it |
| Fake secret in a body | That request passes, the next ones are diverted |
| Decoy account in a login | That request passes, the next ones are diverted |
| Many different missing paths, or many refusals of the WAF in nginx | `[scan] mode`: a `would_divert` line, or diverted. Only the client with that address and that print, see [operations](operations.md#many-people-behind-one-address) |
| Many different pages in a few seconds | `fast_mode`, a separate setting that starts in observe mode |

Without the honeypot, the ban takes the place of the diversion.

## WAF rules

| Id | Rule | Action |
|---|---|---|
| 1000010 | Decoy path, made for each site | Watch, with a rate limit on cloud WAFs |
| 1000020 | Decoy account in a login, made for each site | Watch |
| 1000100 | Security scanner by its own name | Deny |
| 1000110 | Diagnostic page asked from the internet | Deny |
| 1000120 | Method that no browser sends | Deny |
| 1000130 | Login attempts | Rate limit |
| 1000140 | Attack framework by its own name | Watch |
| 1000141 | Probe marker of an attack framework | Watch |
| 1000142 | Unsigned token (`alg: none`) | Watch |
| 1000143 | Header of an attack framework | Watch |
| 1000144 | Invented name of an attack framework in a form | Watch |

The managed rule sets (SQL injection, XSS, file inclusion, command execution, scanner detection) are turned on beside these.

If you make decoys of diagnostic pages (`"diag": true`), `build.py` leaves out rule 1000110, or the WAF would refuse the request before the decoy could answer. Then make a decoy of **every** diagnostic page that you have, or close the others in nginx.

### Conversion

| Platform | Differences |
|---|---|
| Cloud Armor | At most five subexpressions in a rule, a fixed ban of up to an hour. No single cookie or parameter |
| Alibaba Cloud WAF | Its own managed rule sets, to turn on in the console. Upper case and URL decoding are not documented: test with a real request |
| Azure WAF, both | No variable for the path alone: the regex is rewritten for the whole URI. At most 10 values of 256 characters in a condition, so long lists are split. Intervals of 1 or 5 minutes, no ban time. The Default Rule Set is not the CRS: exclusions by hand |
| Azure Front Door | Also, at most **5 rules with a regex** in a policy. Each edge location counts alone. The managed rules need Premium |
| Cloudflare | Regexes need Business or Enterprise, the `log` action needs Enterprise, rules on the body need Enterprise with Advanced application security. Each data center counts alone. Managed rules are turned on in the dashboard |
| ModSecurity | It does not count requests: `ban.py` does that beside nginx |

`out/waf/report.md` lists every rule, what became of it and what to check by hand.

## Detection rules

E = Elastic, G = Google SecOps, M = Microsoft Sentinel, S = Splunk, W = Wazuh 4.

| Rule | E | G | M | S | W | Typical false positive |
|---|---|---|---|---|---|---|
| Decoy path requested | yes | yes | yes | yes | yes | Internet-wide scanners, your own scans |
| Decoy, then the application | yes | yes | yes | yes | yes | As above |
| Fake secret of a decoy in use | yes | | yes | yes | yes | None expected |
| One fake secret from several addresses | yes | | yes | yes | yes | Two attackers who read the same decoy |
| Decoy account in a login of the site | yes | yes | yes | yes | yes | Your own tests |
| Decoy account at the company sign-in | | yes | Entra ID | | | Your own tests |
| Decoy cloud account in use | | yes | | | | None expected |
| Decoy Kubernetes Secret read | yes | yes | yes | yes | yes | Tools that read every Secret |
| Burst of missing paths, slow enumeration | yes | yes | yes | yes | partly | Broken links after a release, offices behind one address |
| Many different paths | yes | | yes | yes | partly | Crawlers |
| Client that works like an AI agent | yes | partly | yes | yes | | Mobile applications, API clients, monitors |
| API description or source map, then the API | yes | yes | yes | yes | yes | Swagger UI, developers |
| Many numbered records read by one client | yes | yes | yes | yes | partly | Exports, long lists |
| SQL injection probes in sequence | yes | yes | yes | yes | partly | Other scanners |
| SQL injection, or many matches, seen by the WAF | yes | | yes | yes | yes | A name with an apostrophe |
| Name or marker of an attack framework | yes | yes | yes | yes | yes | Authorised assessments |
| Invented name in a login | in the row above | yes | in the row above | in the row above | in the row above | Automatic tests of the login |
| Script file where none should be | yes | yes | yes | yes | yes | Applications that answer 200 to any path |
| A server calls an AI service | yes | yes | yes | yes | yes | Systems that use one for work |
| Diagnostic page answered to a client | yes | yes | yes | yes | yes | Monitoring through the public address |

**One fake secret from several addresses** joins the addresses of an attacker who keeps changing them. It looks back six hours and alerts when a secret reaches 2, 5 and 10 addresses, with the list of addresses (in Wazuh: at each use from another address). Every visitor reads the same fake secrets, so two attackers who read the same decoy can match too. In Elastic, an alert can come twice. Google SecOps does not have it, because the kit does not send it the log of the decoys.

What "partly" means:

- **Wazuh, different paths.** Wazuh compares each earlier request with the last one. It does not count unique paths, so a client that asks for a few paths in turn, many times, can match.
- **Wazuh, numbered records.** Only numbers in the path (`/orders/123`), not in the query (`?id=123`).
- **Wazuh, SQL probes.** Only in the order quote, minus, double quote.
- **SecOps, AI agent.** Only the part on API descriptions, not the one on pauses.

Notes:

- **Client that works like an AI agent** looks at pauses, bursts and missing `Referer`, not at names. It judges each quarter of an hour once, after its end. Never ban on it alone.
- **A server calls an AI service** needs logs of *outgoing* traffic. Without them it sees nothing.
- **Script file** can be a web shell: look at the file on the server.
- A signature that does not match says nothing. A name changes in one line.
- The Elastic rules work with the free Basic licence. To see one attacker on one row, group the alerts by `source.ip`.
