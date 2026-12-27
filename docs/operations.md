# Operating guide

All commands run from `kit/`. Every setting is explained in `sites/example/site.toml`.

## Before the first build

1. **Write your decoys** in `decoys/candidates.json`. Good ones look like something your application could really have. Keep them private.
2. **Search for real ones.** If a file like your decoy exists in the public folder, remove it and change its secrets. A decoy hides it, it does not protect it.
3. **Fill in `[proxy]`.** `trusted` needs all your proxies, including the address of the load balancer. If one is missing, nginx takes it for the client, and one ban would hit all users.
4. **Rename** `decoy-ns` and `decoy-svc` in `decoys/`, `ingress/` and the tests.

Fields of a decoy: `path`, `body`, `status`, `content_type`; `{{token:name}}` is a fake secret; `auth` asks for one; `tree` takes every path below; `missing` answers like an unknown path and still counts; `diag` marks a diagnostic page; `accounts` shows the decoy accounts, as `lines` or `json`.

## Reading the application

- **Paths.** `paths.py` only reads files. Routes created at run time are not there: they come from the logs (`observed.json`) and from `extra_paths`.
- **Headers.** `headers.py` sends two GET requests a second, only to the hosts in `site.toml`. Run it from outside, through the CDN and the WAF, or give it a HAR file from a browser. Repeat it after a release that changes the headers.
- **Thresholds.** `baseline.py` reads logs of nginx, Apache, Google load balancers, Alibaba WAF and Elastic. Use at least 14 days with no known attack. The saved files hold no address and no query string.

Read `out/decoys.md` and `out/waf/report.md` after each build.

## Behind a load balancer

nginx sees the address and the TLS of the load balancer, not those of the client. `[proxy]` says how to get them back:

| Load balancer | Setting |
|---|---|
| HTTP, CDN or cloud WAF | `client_from_right` counts from the right of `X-Forwarded-For`; the left part can be forged. All your proxies in `trusted` |
| TCP, with the PROXY protocol | `client_from_right = 0`, `client_address = "proxy_protocol"`, its addresses in `trusted`, and `listen 80 proxy_protocol;` in nginx |
| TCP, keeps the source address | `client_from_right = 0`, nothing else |

- In Kubernetes, a Service with `externalTrafficPolicy: Cluster` can show nginx the address of a node. Use `Local`, or the PROXY protocol.
- If your load balancer can write the TLS print of the client (such as JA4) in a header, name it in `tls_print_header`. It must **replace** any value sent by the client.
- The servers must accept traffic only from the proxies.

## Honeypot

```
python3 tools/snapshot.py sites/myapp       # copies the public pages. READ sites/myapp/snapshot/report.md
python3 tools/build.py    sites/myapp
```

- JSON is not copied, because it may be about real people. The report lists it, and `include` adds what is public.
- With ModSecurity and the CRS, load `out/waf/modsecurity-before-crs.conf` **before** the CRS, or the CRS may refuse a decoy. Exclude the decoy paths from the managed rules of a cloud WAF too.
- An existing nginx rule that refuses hidden files can answer before the decoy. Include `decoy-locations.conf` first.

## nginx

- In `http`: `ban-map.conf`. In each `server`: `ban-server.conf`, `decoy-locations.conf`, `scan-log.conf`.
- An `access_log` in a block switches off the inherited ones: repeat yours beside `scan-log.conf`.
- Set `worker_shutdown_timeout`: every reload leaves the old workers alive until their connections end.

## Many people behind one address

Offices, VPNs and mobile networks share one address. So a scan moves only the client with that address **and** that print, written `203.0.113.9#17`. The print is a number from 1 to 256 that nginx makes from the User-Agent, or from `tls_print_header`. No text sent by a client gets into the configuration.

- A decoy, a fake secret or a decoy account still moves the whole address: nobody gets there by chance.
- Someone who changes the User-Agent at each request has many prints. When all the prints of one address together go 3 times over a limit (`whole_ip`), the whole address is moved. `whole_ip = 0` turns this off.
- `ban.py remove 203.0.113.9` frees everybody there, `203.0.113.9#17` only that client. `by = "ip"` ignores the print.
- Two clients of one address share a number once in 256 times. Two people with the same browser have the same print, and are moved together.
- A User-Agent is easy to change, a TLS print much less.
- **What it costs.** An attacker who scans with one tool and reads existing pages with another keeps the second one on the real site, until it touches a decoy or goes over a limit itself. A TLS print does not change this: two tools have two prints. In a test, the scanner was diverted within seconds, and all 60 requests of the second tool reached the real site.
- **Which one to choose.** Keep `by = "print"` when your users share addresses. Use `by = "ip"` for internal sites, or when you know the few addresses that connect: a scan then moves the whole address at once.

## Ban list

One server, as a service that is always on:

```
tail -F decoy.log | ban.py watch --reload "nginx -s reload" --listen 127.0.0.1:5514
```

Kubernetes, with `REPLACE_REGISTRY` and `REPLACE_TAG` filled in:

```
kubectl -n decoy-ns create secret generic decoy-seed --from-literal=seed="$(openssl rand -hex 32)"
kubectl apply -k out/decoys
kubectl apply -k out/ingress
kubectl -n decoy-ns exec deploy/decoy-svc -- /web -config /etc/web/decoys.json -secrets > list.conf
kubectl -n NS create secret generic fake-secrets --from-file=list.conf
kubectl -n NS patch deploy NGINX --patch-file out/ingress/k8s/nginx-sidecar.yaml
```

The namespace must exist before its secret. Repeat the two `fake-secrets` steps when the decoys or the seed change, and delete `list.conf` afterwards.

For the analyst:

```
kubectl -n NS exec deploy/ban-controller -- ban.py list
kubectl -n NS exec deploy/ban-controller -- ban.py remove 203.0.113.9
kubectl -n NS exec deploy/ban-controller -- ban.py add 203.0.113.9 --reason "case 123"
```

Every change is one JSON line (`client_diverted`, `client_banned`, `client_released`), ready for a SIEM.

## From observing to blocking

1. Deploy with `[scan] mode = "observe"` and the cloud rules in preview.
2. Read the `would_divert` lines for at least two weeks. Look for crawlers, broken links and offices behind one address. Put legitimate addresses in `[ban] never`.
3. Turn on `divert`, then `--enforce` for the cloud WAF rules, one step at a time.
4. Leave `fast_mode` for last: an application that makes many API calls for one page can pass it.

To go back, set `mode = "off"` or `enabled = false` for the honeypot, build and apply again.

## Decoy accounts

Before using a name, check that nobody has it: user directory, business applications, former staff, suppliers. Whoever logs in with it is diverted. Use different names for each site, so an alert also tells where the name came from.

## WAF on Azure and Cloudflare

`build.py` writes these files in `out/waf/`. Read `report.md` first: it says what each platform cannot hold.

**Azure.** Each template makes a **new** policy, in detection mode, with the converted rules and the Default Rule Set. Give it a name that is not in use, because a policy with the same name is replaced. It protects nothing until you link it to a gateway, a listener or a Front Door domain.

```
az deployment group create -g GROUP -f out/waf/azure/application-gateway.json -p policyName=NAME
az deployment group create -g GROUP -f out/waf/azure/front-door.json          -p policyName=NAME sku=Premium_AzureFrontDoor
```

On Front Door, rules on addresses use the address of the connection (`SocketAddr`), which a client cannot forge. If another proxy stands in front, change it to `RemoteAddr`.

**Cloudflare.** The tool adds or updates its own rules in the zone and leaves the others as they are:

```
CLOUDFLARE_API_TOKEN=... python3 tools/cloudflare_apply.py out/waf/cloudflare/rules.json ZONE_ID        # only shows the changes
CLOUDFLARE_API_TOKEN=... python3 tools/cloudflare_apply.py out/waf/cloudflare/rules.json ZONE_ID --go
```

Without an Enterprise plan the `log` action is refused. Convert with `--enforce` and keep only the rules that you are ready to block with.

Neither platform lets these blocks carry a `Retry-After` of your choice, so the ban of the whole host stays in nginx.

## SIEM

The rules expect the JSON logs of nginx, ModSecurity and the decoy service. In nginx:

```
log_format kit escape=json '{"time":"$time_iso8601","client_ip":"$remote_addr","host":"$host","method":"$request_method",'
  '"uri":"$request_uri","status":$status,"bytes":$body_bytes_sent,"duration":$request_time,'
  '"user_agent":"$http_user_agent","referer":"$http_referer","request_id":"$request_id","banned":"$client_banned"}';
```

`banned` is 0 for an ordinary client, 1 for a banned one and 2 for one in the honeypot. Keep `time` as the first field.

### Elastic

```
ES_URL=... KIBANA_URL=... ES_USER=... ES_PASSWORD=... python3 out/elk/install.py       # --print only shows the rules
```

When counting alerts through the API, leave out those with `kibana.alert.building_block_type`: they are the single events of a sequence.

### Microsoft Sentinel

```
az deployment group create -g GROUP -f out/sentinel/tables.json          -p workspace=WORKSPACE
az deployment group create -g GROUP -f out/sentinel/analytics-rules.json -p workspace=WORKSPACE enabled=false
```

Send the logs to the tables with a data collection rule. For nginx and ModSecurity, if each line arrives in `RawData`:

```
source | extend j = parse_json(RawData) | where isnotempty(j.uri)
| project TimeGenerated = todatetime(j.time), client_ip = tostring(j.client_ip), host = tostring(j.host), method = tostring(j.method), uri = tostring(j.uri), status = toint(j.status), bytes = tolong(j.bytes),
    user_agent = tostring(j.user_agent), referer = tostring(j.referer), request_id = tostring(j.request_id), banned = tostring(j.banned)

source | extend t = parse_json(RawData).transaction | where isnotempty(t.client_ip)
| project TimeGenerated = now(), client_ip = tostring(t.client_ip), request_id = tostring(t.unique_id), host = tostring(t.request.hostname), uri = tostring(t.request.uri), messages = t.messages
```

Tables with other names go in `[sentinel]` of `site.toml`. Start with `enabled=false` and turn the rules on one at a time. Each rule opens at most one incident a day for a client. A rule whose table does not exist (Entra ID, AKS, DNS) cannot be created: remove it from the template.

### Splunk

Copy `out/splunk` to `$SPLUNK_HOME/etc/apps/agent_defense`, on the search heads and wherever the logs are parsed. The index is in `[splunk]` of `site.toml`, the source types are `kit:gateway`, `kit:waf`, `kit:decoy` and `kit:k8s_audit`. Alerts go to "Triggered Alerts": add your own actions in `local/`. The search for AI services needs the Network Resolution data model, or your own macro `kit_dns`.

### Wazuh 4

1. Copy the files in `out/wazuh/etc/` to `/var/ossec/etc/` on the server.
2. Add `out/wazuh/ossec-localfile.xml` to the configuration of the agents that have the logs. The prefix that it writes is what the decoders look for.
3. Check with `/var/ossec/bin/wazuh-analysisd -t`, then restart the manager.

The rules use the ids 110500 to 110621. Those of level 2 only count, and with the default settings they are not written as alerts. High thresholds over a day keep many events in memory: watch the memory of the manager.

### All of them

Decoy accounts, thresholds, excluded addresses and allowed hosts come from `site.toml`. Set the namespace of the decoy Secret by hand, where the files say `REPLACE_DECOY_NAMESPACE`.
