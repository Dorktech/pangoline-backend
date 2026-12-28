#!/usr/bin/env python3
"""Guard drift check: shared rule vectors vs the Python Pangoline library.

The backend guard is a JS implementation of library rules. This script
fails when the two sides drift:

  * guard/rule-vectors.json floors / canary prefix vs library constants
    (pangoline/config.py token TTL ceiling, pangoline/canary.py prefix,
    pangoline/code_lock.py no-self-approval),
  * every invariant rule id in the vectors is actually emitted by the
    JS guard/server sources,
  * the JS sources really load the vectors (not a copied constant),
  * guard-routes.json matches the route registry size in the JS source.

Usage:
  python3 scripts/check-guard-drift.py [--library DIR] [--allow-missing-library]

Library location: --library, else $PANGOLINE_LIBRARY_DIR, else
../guardrail-unified-release-v0.4 next to the backend. Exit 0 = no
drift, 1 = drift, 2 = library not found (and not allowed missing).
"""
import argparse
import json
import os
import re
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent
REQUIRED_FORBIDDEN = {
    "code", "diff", "tree", "filecontents", "filelist", "filecontent",
    "source", "sourcecode", "content", "payload", "patch", "files",
}


def read(path):
    return Path(path).read_text(encoding="utf-8", errors="replace")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", default=os.environ.get("PANGOLINE_LIBRARY_DIR"))
    parser.add_argument("--allow-missing-library", action="store_true")
    args = parser.parse_args()

    problems = []
    checks = []

    vectors = json.loads(read(BACKEND / "guard" / "rule-vectors.json"))
    guard_js = read(BACKEND / "src" / "pangoline-guard.js")
    server_js = read(BACKEND / "src" / "server.js")

    # JS must consume the vectors, not a private copy of the constants.
    if "rule-vectors.json" not in guard_js:
        problems.append("src/pangoline-guard.js does not load guard/rule-vectors.json")
    if "RULE_VECTORS.forbiddenPayloadKeys" not in server_js:
        problems.append("src/server.js does not take forbidden keys from RULE_VECTORS")
    checks.append("JS guard/server load shared rule vectors")

    # Forbidden keys must keep covering the known IP-carrying names.
    missing = REQUIRED_FORBIDDEN - set(vectors["forbiddenPayloadKeys"])
    if missing:
        problems.append(f"forbiddenPayloadKeys lost required keys: {sorted(missing)}")
    checks.append("forbidden payload keys cover required set")

    # Every invariant rule id must be emitted somewhere in the JS sources.
    for rule in vectors["invariants"]:
        if rule not in guard_js and rule not in server_js:
            problems.append(f"invariant {rule} in vectors but never emitted by JS guard/server")
    checks.append(f"{len(vectors['invariants'])} invariant rule ids present in JS sources")

    # guard-routes.json must match the registry entries in the JS source.
    routes = json.loads(read(BACKEND / "guard-routes.json"))["routes"]
    registry_entries = len(re.findall(r"\{ method: '(?:GET|POST|PUT|PATCH|DELETE)', pattern:", guard_js))
    if len(routes) != registry_entries:
        problems.append(
            f"guard-routes.json has {len(routes)} routes, registry has {registry_entries}; "
            "regenerate with: node scripts/guard-routes.js")
    checks.append(f"guard-routes.json matches registry ({len(routes)} routes)")

    # Library-side constants.
    library = Path(args.library) if args.library else BACKEND.parent / "guardrail-unified-release-v0.4"
    config_py = library / "pangoline" / "pangoline" / "config.py"
    canary_py = library / "pangoline" / "pangoline" / "canary.py"
    code_lock_py = library / "pangoline" / "pangoline" / "code_lock.py"
    if not (config_py.exists() and canary_py.exists() and code_lock_py.exists()):
        if args.allow_missing_library:
            print(f"WARNING: Pangoline library not found at {library}; library-side checks skipped")
        else:
            print(f"ERROR: Pangoline library not found at {library} "
                  "(set PANGOLINE_LIBRARY_DIR or pass --allow-missing-library)")
            return 2
    else:
        config_src = read(config_py)
        m = re.search(r'"token_max_ttl_seconds":\s*(\d+)', config_src)
        if not m:
            problems.append("library config.py: token_max_ttl_seconds default not found")
        elif int(m.group(1)) != vectors["floors"]["maxTokenTtlSec"]:
            problems.append(
                f"TTL drift: library token_max_ttl_seconds={m.group(1)} "
                f"vs vectors floors.maxTokenTtlSec={vectors['floors']['maxTokenTtlSec']}")
        if "1..900" not in config_src and "hard ceiling 900" not in config_src:
            problems.append("library config.py: 900s hard ceiling text not found; verify TTL floor manually")
        checks.append("token TTL floor matches library config")

        m = re.search(r'CANARY_TOKEN_PREFIX\s*=\s*"([^"]+)"', read(canary_py))
        if not m:
            problems.append("library canary.py: CANARY_TOKEN_PREFIX not found")
        elif m.group(1) != vectors["canaryPrefix"]:
            problems.append(
                f"canary prefix drift: library {m.group(1)!r} vs vectors {vectors['canaryPrefix']!r}")
        checks.append("canary prefix matches library")

        if vectors["libraryChecks"]["noSelfApprovalText"] not in read(code_lock_py):
            problems.append("library code_lock.py: no-self-approval rule text not found")
        if vectors["floors"]["noSelfApproval"] is not True:
            problems.append("vectors floors.noSelfApproval must stay true")
        if vectors["floors"]["safetyCarveOut"] is not True:
            problems.append("vectors floors.safetyCarveOut must stay true")
        if vectors["floors"]["hardMode"] != "enforce":
            problems.append("vectors floors.hardMode must stay 'enforce'")
        checks.append("no-self-approval / safety carve-out / hard mode floors intact")

    for check in checks:
        print(f"ok: {check}")
    if problems:
        for problem in problems:
            print(f"DRIFT: {problem}")
        return 1
    print("guard drift check: no drift")
    return 0


if __name__ == "__main__":
    sys.exit(main())
