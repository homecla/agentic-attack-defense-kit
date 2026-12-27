# Architecture

```mermaid
flowchart LR
    C[Client] --> W[CDN / cloud WAF / load balancer]
    W --> N[nginx]
    N -->|ordinary client| A[Application]
    N -->|decoy path, or diverted client| D[Decoy service and honeypot]
    N -->|scan signals, UDP| B[ban.py controller]
    D -->|log| B
    B -->|list with expiry times| N
    N -->|logs| S[SIEM]
    D -->|logs| S
```

## Parts

| Folder in `kit/` | Content |
|---|---|
| `tools/` | Reads the application and writes all the files for one site |
| `rules/` | WAF rules in ModSecurity syntax, the only source |
| `decoys/` | Decoy service in Go, standard library only. It has no access to the network |
| `ingress/` | nginx configuration, and `ban.py`, which keeps the list of clients |
| `elk/` | Ingest pipelines and detection rules for Elastic Security |
| `secops/` | The same detections in YARA-L for Google SecOps |
| `sentinel/` | KQL queries for Microsoft Sentinel. `build.py` makes the ARM template |
| `splunk/` | A Splunk app with the same searches |
| `wazuh/` | Decoders and rules for Wazuh 4 |
| `sites/example/` | Commented settings |

## The path of a client

1. **Ordinary.** nginx passes the requests to the application.
2. **Contact.** The client asks for a decoy, or sends a fake secret. The decoy service answers with the same headers as the application and writes a log line.
3. **Diverted.** `ban.py` puts the client on the list, and nginx reloads. From here the decoy service answers everything, at the same address: public pages from a static copy, private data never.
4. **Banned.** When the time in the honeypot is over, nginx answers `429` with `Retry-After` on the whole host.
5. **Free.** Every entry expires. `ban.py remove` does it earlier.

A fake secret in a header or in the query is stopped before it reaches the application, from any address. In a request body, nginx learns of it only after the answer, so that request passes and the next ones do not.

## Decoys

`build.py` leaves out any decoy whose path is in use, or may be: `/items/{id}` also answers to `/items/new`. `out/decoys.md` gives the reasons.

Fake secrets are derived from a random seed, so two installations never share a value. Each one has a name, and the log says which one was used: it tells which page the attacker had read.

Decoy accounts are names that nobody has. They appear in the decoys, and trying one at the real login raises an alert, even from a new address.

## Kubernetes

- A **controller** reads the decoy logs and updates one ConfigMap.
- An **agent** beside each nginx follows the ConfigMap and reloads nginx.
- The controller can change only that ConfigMap. The agent can only read it.
- When the controller is down, bans still expire but nobody new is diverted. When it returns, it recovers the last minutes.
- When the Kubernetes API is down, nginx keeps the last list.

On a single server, `ban.py watch` does the same work with a file.

## Client address

Everything depends on the right client address. `[proxy]` in `site.toml` says once where the client is in `X-Forwarded-For`, counting **from the right**, because the client can write the left part. nginx, the decoys, the logs and the ban list all use it. The servers must accept traffic only from the proxies.
