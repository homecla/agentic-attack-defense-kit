#!/usr/bin/env python3
"""Add the converted rules to a Cloudflare zone, or update them. The other rules of the zone stay as they are.

  CLOUDFLARE_API_TOKEN=... cloudflare_apply.py out/waf/cloudflare/rules.json ZONE_ID [--go]

Without --go it only reads the zone and says what it would do. Rules are recognised by "kit_<id>" at the start of the description.
A rule that is no longer in the file is named, never deleted. Token: Zone WAF Edit, for this zone only.
"""
import argparse, json, os, sys, urllib.error, urllib.request
from pathlib import Path


def call(method, path, body=None):
    req = urllib.request.Request(os.environ.get("CLOUDFLARE_API", "https://api.cloudflare.com/client/v4") + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": "Bearer " + os.environ["CLOUDFLARE_API_TOKEN"], "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.load(r)["result"]
    except urllib.error.HTTPError as e:
        if e.code == 404 and method == "GET":
            return None
        sys.exit(f"{method} {path}: {e.code} {e.read().decode(errors='replace')[:600]}")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("rules", type=Path)
    p.add_argument("zone")
    p.add_argument("--go", action="store_true", help="make the changes")
    a = p.parse_args()
    if not os.environ.get("CLOUDFLARE_API_TOKEN"):
        sys.exit("CLOUDFLARE_API_TOKEN is missing")
    key = lambda r: r.get("description", "").split(" ")[0]
    for phase, rules in json.loads(a.rules.read_text()).items():
        there = call("GET", f"/zones/{a.zone}/rulesets/phases/{phase}/entrypoint")
        mine = {key(r): r for r in (there or {}).get("rules", []) if key(r).startswith("kit_")}
        if there is None and rules:
            print(f"{phase}: new, with {len(rules)} rules")
            if a.go:
                call("POST", f"/zones/{a.zone}/rulesets", {"name": "default", "kind": "zone", "phase": phase, "rules": rules})
            continue
        for r in rules:
            old = mine.pop(key(r), None)
            if old and all(old.get(k) == v for k, v in r.items()):
                continue
            print(f"{phase}: {'change' if old else 'add'} {r['description']} ({r['action']})")
            if a.go:
                call(*(("PATCH", f"/zones/{a.zone}/rulesets/{there['id']}/rules/{old['id']}") if old else ("POST", f"/zones/{a.zone}/rulesets/{there['id']}/rules")), r)
        for r in mine.values():
            print(f"{phase}: no longer in the file, remove it by hand if you want: {r['description']}")
    if not a.go:
        print("nothing changed: add --go")


if __name__ == "__main__":
    main()
