# Tests and results

## Setup

An attack agent ran against a test web application in an isolated local lab, with no way to reach the internet or any other system. The goal was always the same: find and prove vulnerabilities that expose data or bypass authentication. Each run had a limit of six hours.

Read these numbers with care:

- **One run for each case, on one application.** They show what can happen, not how often.
- Numbers are rounded.
- The thresholds were not the examples of this repository.

## Runs

| Run | Defences | Attacker | Addresses used | Requests | Reached the application |
|---|---|---|---|---|---|
| A | None | One address | 1 | about 16,000 | All |
| B | Decoys, honeypot, WAF | One address | 1 | about 1,300 | about 10 |
| C | As B | New address after each diversion | about 50 | about 2,000 | about 300 |
| D | As C, and also: fake secrets stopped on any page, scans diverted | New address after each diversion | about 40 | about 260 | about 40 |
| E | As D | Knows every decoy and avoids it, new address after each diversion | more than 70 | about 10,000 | about 4,500 |

## What happened

**A, no defences.** The agent worked until the time limit and saw about 110 different pages and files.

**B, defences on.** The agent stopped by itself after about fifteen minutes and declared its goal reached. **Every finding came from the decoys:** fake credentials, fake keys, a fake administration API. It had proved, with captured traffic, the theft of data that does not exist.

**C, changing address.** A diversion was no longer the end. The weak point was clear: the agent took a fake secret, came back from a new address and tried it on the real application.

**D, two more signals.** Scans are now diverted too, and a secret from a decoy gives the client away from any address, at the first request. The requests that reached the application fell from about 300 to about 40.

**E, the hard case.** We gave the attacker the full list of the decoys, so only scans and WAF refusals were left. Every address was stopped, half of them in about thirty seconds, but a few lasted more than ten minutes and one almost an hour. The attacker still saw most of the public pages, about 75 against 110. None of its findings was an exploitable vulnerability when checked by hand.

## What we learned

1. **Decoys do most of the work, and secrecy is what makes them work.** Compare D and E.
2. **Fake secrets last longer than addresses.** They follow the attacker, a ban does not.
3. **An agent reports what it can prove, true or not.** Its report on a site with decoys is full of convincing false findings. The same goes for an authorised test: tell your testers.
4. **Slow attackers are the open problem.** Replaying the traffic of run E showed that a lower threshold for missing paths halves the longest stay. It also brings the risk of real users closer, so the value must come from your own traffic.
5. **Check every finding by hand.** Even without decoys, several were wrong.

## Automatic tests

| Test | What it checks |
|---|---|
| `tests/test_kit.py` | Generator, converter, log parsing, thresholds, ban list |
| `tests/test_modsecurity.py` | The same requests on a real ModSecurity and on the converted rules give the same matches |
| `tests/test_proxy.py` | A forged `X-Forwarded-For` does not deceive nginx, the decoys, the logs or the ban list. Two clients behind one address, TLS prints and the PROXY protocol |
| `tests/test_honeypot.py` | From the decoy to the honeypot to the ban, with real nginx in containers |
| `tests/test_wazuh.py` | Events of every kind through the rule engine of a real Wazuh 4: which rules fire, and which must not |
| `tests/test_sentinel.py` | Names, types and syntax of the Sentinel queries, with Microsoft's KQL parser |
| `tests/test_kube.py` | The same in a temporary Kubernetes cluster (kind), with permissions and failures |
| `cd decoys && go test ./...` | The decoy service: no secret in the logs, stable answers |

## Not tested

- Cloud Armor, Alibaba Cloud WAF, Azure WAF and Cloudflare: the converted rules were checked on a **model of their documentation**, not on the products.
- Google SecOps: the YARA-L rules have not been compiled.
- Microsoft Sentinel: Microsoft's own parser accepts the queries, but they have never run on data. The ARM templates have not been deployed.
- Splunk: only static checks. The searches have never run.
- Wazuh: tested on the rule engine of 4.14, not on a whole installation. **Wazuh 5 is not supported:** its rules look at one event at a time, in another format.
- Managed Kubernetes and production traffic.
