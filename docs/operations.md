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

## Elastic

```
ES_URL=... KIBANA_URL=... ES_USER=... ES_PASSWORD=... python3 out/elk/install.py       # --print only shows the rules
```

When counting alerts through the API, leave out those with `kibana.alert.building_block_type`: they are the single events of a sequence.
