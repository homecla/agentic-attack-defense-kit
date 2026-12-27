#!/usr/bin/env python3
"""Stop a commit that holds something private.   check_private.py [--staged]

The forbidden words are NOT here: they are in a file outside the repository, one regular expression per line
(# starts a comment). Default ~/.config/agentic-attack-defense-kit/private.txt, or PRIVATE_WORDS. Without the file the check fails.
Turn it on once in each clone:   git config core.hooksPath .githooks
"""
import os, re, subprocess, sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
words = Path(os.environ.get("PRIVATE_WORDS", Path.home() / ".config/agentic-attack-defense-kit/private.txt"))
if not words.exists():
    sys.exit(f"no list of private words: {words}")
rx = [re.compile(l.strip(), re.I) for l in words.read_text().splitlines() if l.strip() and not l.startswith("#")]
if not rx:
    sys.exit(f"{words} is empty")
git = lambda *a: subprocess.run(["git", "-C", str(root), *a], capture_output=True, check=True).stdout
bad = []


def look(where, data):
    for n, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
        bad.extend(f"{where}:{n}" for r in rx if r.search(line))


if "--staged" in sys.argv:
    # What goes into the commit, not what is in the folder.
    for name in filter(None, git("diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z").decode().split("\0")):
        look("name of a file", name.encode())
        look(name, git("show", f":{name}"))
    for who in ("GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"):
        ident = git("var", who)
        look(who, ident)
        if not re.search(rb"<[^<>@]+@users\.noreply\.github\.com>", ident):
            bad.append(f"{who}: the address is not a noreply one of GitHub")
else:
    for f in root.rglob("*"):
        if ".git" not in f.relative_to(root).parts:
            look("name of a file", str(f.relative_to(root)).encode())
            if f.is_file():
                look(str(f.relative_to(root)), f.read_bytes())
# The words themselves are not printed: this output may end up in a public log.
print("\n".join(sorted(set(bad))) or "nothing private found")
sys.exit(bool(bad))
