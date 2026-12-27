"""Shared: the folder of one site, and how two paths compare."""
import ipaddress, json, re, sys, tomllib
from pathlib import Path

GOOGLE_LB = [ipaddress.ip_network(n) for n in ("130.211.0.0/22", "35.191.0.0/16")]


def is_in(ip, nets):
    try:
        ip = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(ip in n for n in nets)


class Site:
    def __init__(self, folder):
        self.dir = Path(folder).resolve()
        self.cfg = tomllib.loads((self.dir / "site.toml").read_text())
        self.name = self.cfg["name"]

    def get(self, section, key, default=None):
        return self.cfg.get(section, {}).get(key, default)

    def proxy(self, required=True):
        """[proxy] -> (position of the client from the right of X-Forwarded-For, trusted networks, decoys behind nginx?)"""
        def stop(why):
            sys.exit(f"{self.dir / 'site.toml'}: [proxy] {why}")
        if "xff_from_right" in self.cfg.get("decoys", {}):
            stop("replaces xff_from_right of [decoys]: see sites/example/site.toml")
        n, nets = self.get("proxy", "client_from_right"), []
        if n is None:
            if not required:
                return 0, [], True
            stop("client_from_right is missing: 0 when the clients connect to your server directly")
        if type(n) is not int or n < 0:
            stop("client_from_right must be 0 or more")
        for t in self.get("proxy", "trusted", []):
            try:
                net = ipaddress.ip_network(t)
            except ValueError as e:
                stop(f"trusted: {e}")
            if net.prefixlen < (8 if net.version == 4 else 16):
                stop(f"trusted: {net} is too wide, anybody in it can forge the address of the client")
            nets.append(net)
        how = self.get("proxy", "client_address", "x-forwarded-for")
        if how not in ("x-forwarded-for", "proxy_protocol"):
            stop('client_address must be "x-forwarded-for" or "proxy_protocol"')
        if how == "proxy_protocol":
            if n or not nets:
                stop("client_address = \"proxy_protocol\" needs client_from_right = 0 and the addresses of the load balancer in trusted")
            return n, nets, self.get("proxy", "decoys_behind_nginx", True)
        if bool(n) != bool(nets):
            stop("client_from_right above 0 needs the proxies in trusted, and 0 needs an empty list")
        # The recursive search of nginx stops at the first address that is not trusted: here, the load balancer itself.
        if n > 1 and all(any(t.version == g.version and t.subnet_of(g) for g in GOOGLE_LB) for t in nets):
            stop("trusted has only the ranges of Google: add the IP of YOUR load balancer, or nginx takes it for the client")
        return n, nets, self.get("proxy", "decoys_behind_nginx", True)

    def load(self, name):
        f = self.dir / name
        return json.loads(f.read_text()) if f.exists() else None

    def save(self, name, data):
        (self.dir / name).write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n")
        print(self.dir / name)


PARAM = re.compile(r"^(?::\w+.*|\{[^}]*\}|<[^>]*>|\[[^\]]*\]|\$\w+|\*.*)$")


def norm(p):
    """/a//b/?x -> /a/b ; every kind of parameter -> {}"""
    p = re.sub(r"/{2,}", "/", "/" + p.split("?")[0].split("#")[0].strip("/ "))
    return "/".join("{}" if PARAM.match(s) else s for s in p.split("/"))


def matches(template, path):
    a, b = template.lower().split("/"), path.lower().split("/")
    return len(a) == len(b) and all(x == "{}" or x == y for x, y in zip(a, b))


def check(path, used):
    """Is a decoy path free? ('used' | 'suspect' | 'free', evidence)"""
    path, suspect = norm(path), None
    for u in used:
        p, kind = u["path"], u["kind"]
        if kind == "regex":
            try:
                if re.search(p, path, re.I) and p not in ("/", "^/", ".*", "^/.*"):
                    suspect = suspect or u
            except re.error:
                pass
        elif kind == "prefix":
            if p != "/" and path.lower() == p.lower():
                return "used", u
        elif matches(p, path):
            if "{}" not in p.split("/"):
                return "used", u
            suspect = suspect or u        # /items/{} answers to /items/new too
        elif kind == "route" and p != "/" and "{}" not in p and path.lower().endswith(p.lower()):
            suspect = suspect or u        # a router can be mounted under a prefix that the source line does not show
    return ("suspect", suspect) if suspect else ("free", None)
