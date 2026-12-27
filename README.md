# agentic-attack-defense-kit

Generic defences against automated attacks run by AI agents: **detect, deceive, slow down and block**.

Offensive frameworks driven by language models can now map a web application, try hundreds of ideas and follow up on what they find with nobody at the keyboard. The project started from one of them, the open source tool ARTEX, but nothing here depends on it: a rule that only knows a tool's name stops working when somebody changes one line.

> **Status:** tested in a local lab only. Nothing here has run on a real Google Cloud, Alibaba Cloud, Azure, Cloudflare, Google SecOps, Microsoft Sentinel or Splunk installation. Start in observe mode.

## The idea

An agent reads whatever it is given and acts on it. So the kit does not try to recognise the agent. It gives it something that no legitimate user would ever touch, and watches what happens.

| Layer | What it does |
|---|---|
| **Decoys** | Pages that nothing links to, with the same headers as the real site and fake secrets that work nowhere |
| **Honeypot** | Whoever touches a decoy keeps getting answers at the same address, from a static copy of the public pages. The ban comes later |
| **Behaviour** | Scans, bursts, many refusals of the WAF, fake secrets and decoy accounts in use |
| **WAF rules** | Written once in ModSecurity syntax, converted for Cloud Armor, Alibaba Cloud WAF, Azure WAF (Application Gateway and Front Door) and Cloudflare |
| **Detection** | Rules for Elastic Security, Google SecOps, Microsoft Sentinel, Splunk and Wazuh |

Everything about one application is in one folder, `kit/sites/<name>/`. The rest never names an application.

## Quick start

Python 3.12 or later, no packages to install. Go 1.24 or a container engine for the decoy service.

```
cd kit
cp -R sites/example sites/myapp             # then fill in site.toml
python3 tools/paths.py    sites/myapp       # 1. paths in use, from code, configuration and static files
python3 tools/headers.py  sites/myapp       # 2. real headers, and the answer to unknown paths
python3 tools/baseline.py sites/myapp LOGS  # 3. thresholds, from the logs of normal traffic
python3 tools/build.py    sites/myapp       # 4. everything in sites/myapp/out/
```

Write your own decoys in `kit/decoys/candidates.json` before the last step: the ones in this repository are only examples.

## Documents

- [Approach](docs/approach.md): the reasoning, and what we decided not to do
- [Architecture](docs/architecture.md): the parts, and how a client moves through them
- [Rules](docs/rules.md): every signal and detection rule, with its false positives
- [Tests and results](docs/results.md): what was tried in the lab, including what did not work
- [Operating guide](docs/operations.md): setting up, tuning, releasing a client
- [Lab guide](docs/lab.md): how to build a similar lab

## What was left out on purpose

The decoys, the names of the decoy accounts and the thresholds of a real installation are not here, and should not be in yours. A decoy that an attacker can look up is not a decoy.

- **Decoy paths and accounts** in this repository are invented examples.
- **Every number** is an example. Learn yours from your own traffic.
- **The Kubernetes names** `decoy-ns` and `decoy-svc` say what they are. Change them before use.

## Security problems

Report them in private: see [SECURITY.md](SECURITY.md).

## Use

Defend systems that you own or run. Test only systems that you are authorised to test.

## License

[Apache 2.0](LICENSE). Material from other projects is listed in [THIRD_PARTY.md](THIRD_PARTY.md).
