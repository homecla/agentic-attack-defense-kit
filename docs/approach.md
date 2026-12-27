# Approach

## Starting point

Signatures age badly against an agent. The user agent, the marker strings and the order of the requests are all one edit away from changing, and the model words its requests differently each time. Three things are harder to change:

1. **It has to look around.** An agent does not know the application, so it asks for paths that do not exist and for files that nobody links to.
2. **It uses what it finds.** A credential in an answer gets tried. That is the point of the tool.
3. **It works at its own rhythm.** Read, think, ask again.

The kit puts its weight on these three. Signatures are there too, but they only watch.

## Principles

**Generic first.** No rule names an application, a path in use or a host. All of that is read from the application by scripts and kept in its own folder.

**Write a rule once.** WAF rules exist in one syntax. A converter makes the cloud versions, and a report lists whatever could not be converted. Nothing is dropped in silence. Detection rules are written for each SIEM instead, because each one counts and correlates in its own way. They share the values: decoys, accounts and thresholds.

**Divert before blocking.** A block tells the attacker to change address. A diverted client keeps getting plausible answers, spends its time on data that does not exist, and shows how it works.

**Never risk real users.** A person diverted by mistake loses nothing private: cookies stop at nginx, what they type is neither stored nor logged, and one command brings them back. Proxies and allowlisted addresses can never be banned.

**Observe, then enforce.** Cloud WAF rules start in preview or monitor mode. Scans start as a `would_divert` line in a log.

**Learn thresholds, do not copy them.** `baseline.py` takes them from normal traffic. With too little data it says so and stays on the safe side.

## What we decided not to do

| Idea | Why not |
|---|---|
| Talk to the attacker's model through hidden text in the pages | It depends on the model, it is easy to filter, and it tells the attacker that this is a trap |
| Random status codes and false banners on the real site | They break monitoring, caches and real clients |
| Fixed delays of several seconds | They keep the server's connections busy too |
| Block published lists of attacker addresses | Hosting addresses are reused. Use the lists to search old logs |
| Redirect the attacker to another host | The change of address gives it away, and that host may belong to somebody else |
| Ban on behaviour alone | Mobile applications, monitors and crawlers can look like an agent |

## Limits

- An attacker who knows the decoys avoids them. Then only scans and WAF refusals are left. See [the results](results.md).
- A slow scan, or one spread over many addresses, stays under any threshold.
- A very fast burst is mostly over before the diversion starts.
- An attacker who needs only one request, because a known vulnerability is open, is not stopped by any of this. Patching, authentication and hardening come first.
