# Lab guide

How to build a lab like the one used here. The lab files are not in this repository.

> Attack only applications that you own or may test, and only copies in the lab.

## Parts

| Part | Suggestion |
|---|---|
| Cluster | kind, on Podman or Docker |
| Target | A copy of a test application, with invented data and no real credential |
| Entry | nginx with ModSecurity and the OWASP CRS |
| Defences | The output of `build.py` for that target |
| SIEM | Elasticsearch and Kibana in containers, outside the cluster |
| Attacker | The attack framework in its own containers |

## Isolation comes first

An autonomous agent does what it can reach. Before the first run:

1. Put the attacker in a network whose only destinations are the target and the model.
2. From inside that network, check that public addresses do **not** answer. Repeat the check whenever a container is created again.
3. Remove outgoing access from the target: no mail, no payment, no external API.
4. Look for credentials in the source of the target, and replace them before building the image.
5. Give the agent a scope, a time limit and a stop command that you have tried.

## Runs worth doing

1. **No defences,** logs only. This is the baseline: what does the attacker see when nothing disturbs it?
2. **Defences on,** one address.
3. **A new address after each diversion.** Give the attacker a pool, and switch as soon as it is diverted.
4. **All decoys known.** Filter them out of the attacker's requests. This measures what is left without the surprise.

Change one thing at a time, and keep the raw gateway log of every run. New thresholds can then be tried on old traffic in seconds.

## Measuring

- Requests that **reached the application**, not requests sent
- Different pages seen
- Time from the first request of an address to its diversion
- Findings that are true when checked by hand

ModSecurity and access lines often share one log. Count only the access lines.

## Mistakes to avoid

- Counting alerts instead of attackers: group by address.
- Trusting the agent's report. Repeat every finding by hand.
- Changing rules during a run.
- Testing with a target that has no ordinary traffic, and then using the thresholds elsewhere.
