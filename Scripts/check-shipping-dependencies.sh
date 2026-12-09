#!/bin/sh
# Fails when a shipping executable links the fake extension or the policy service, so no build of
# `tinybouncer` or `tinybouncer-mcp` can answer with demo data. The store belongs to the system
# extension alone, so the clients may not link it either. Reads the target graph from
# `swift package describe` and fails closed: a missing target or unreadable output is an error.
set -eu

description=$(swift package describe --type json)

printf '%s' "$description" | python3 -I -c '
import json, sys

shipping = ["tinybouncer", "tinybouncer-mcp"]
forbidden = {"FakeExtension", "TinyBouncerService", "TinyBouncerStore"}

targets = {t["name"]: t.get("target_dependencies") or [] for t in json.load(sys.stdin)["targets"]}
failed = False
for name in shipping:
    if name not in targets:
        print(f"{name}: no such target in the package", file=sys.stderr)
        failed = True
        continue
    closure, pending = set(), [name]
    while pending:
        for dependency in targets.get(pending.pop(), []):
            if dependency not in closure:
                closure.add(dependency)
                pending.append(dependency)
    for module in sorted(closure & forbidden):
        print(f"{name} depends on {module}, which a client must never link", file=sys.stderr)
        failed = True
sys.exit(1 if failed else 0)
'
