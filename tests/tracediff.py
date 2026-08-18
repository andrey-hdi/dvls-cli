#!/usr/bin/env python3
"""Compare two mockdvls request traces.

The traces come from driving the same mock server twice: once with
Devolutions' own Go client (the oracle) and once with dvls-cli. What must
match is every call's identity — method, path, normalised query, and which
header carried the credential.

Traces are compared as SORTED multisets, not as sequences. The order in which
a client visits independent entries is its own design choice; the order in
which it walks pages of one listing is not, and that is preserved inside each
line's query (pageNumber=1, pageNumber=2, ...), so a client that stops early
still shows up as a missing line.

Request bodies are compared field by field, and asymmetrically on purpose:

  a key both send with different values      ERROR — same input, different
                                             wire format, one of them is wrong
  a key only the oracle sends                noted — go-dvls fills in fields
                                             dvls-cli has no value for
                                             (description, expiration); the
                                             server treats them as optional
  a key only dvls-cli sends                noted, and worth reading — it is
                                             a field with no precedent in the
                                             reference implementation

Whole calls may be excluded with --ignore METHOD:PATH-PREFIX, for endpoints
where go-dvls has no equivalent to compare against and therefore cannot be an
oracle. Ignored calls are counted and reported, so the exclusion stays visible
rather than quietly shrinking what the test checks.

A shared key may be DECLARED as an intended divergence with --allow KEY=REASON.
Declared keys are printed with their reason on every run rather than hidden:
the point is that a deliberate departure from the reference implementation
stays visible and keeps having to justify itself, not that it stops being
mentioned.

Exit status is 0 when the call sets match and no undeclared shared key
disagrees.
"""

import json
import sys
from collections import Counter


def load(path):
    lines = []
    with open(path) as f:
        for raw in f:
            raw = raw.strip()
            if not raw:
                continue
            lines.append(json.loads(raw))
    return lines


# Set by --allow-auth. The auth header is normally part of a request's
# identity — which header carried the credential is a protocol fact, and
# swapping them is a silent 401 against a real server. It may only be dropped
# from the comparison when the two clients genuinely authenticate differently,
# and the reason is then printed on every run like any other divergence.
ALLOW_AUTH = None


def identity(line):
    """The part of a request that must be identical, as a hashable tuple."""
    auth = "" if ALLOW_AUTH else line.get("auth", "")
    return (line["method"], line["path"], line.get("query", ""), auth)


def fmt(ident):
    method, path, query, auth = ident
    q = f"?{query}" if query else ""
    return f"{method} {path}{q}" + (f"  [auth: {auth}]" if auth else "")


def compare_bodies(go_lines, rust_lines, allowed):
    """Pair up bodies by request identity and diff their shared keys."""
    errors, notes, declared = [], [], []
    by_ident = {}
    for line in go_lines:
        by_ident.setdefault(identity(line), []).append(line.get("body"))

    for line in rust_lines:
        ident = identity(line)
        rust_body = line.get("body")
        go_bodies = by_ident.get(ident)
        if not go_bodies:
            continue
        go_body = go_bodies[0]
        if not isinstance(go_body, dict) or not isinstance(rust_body, dict):
            continue

        for key in sorted(set(go_body) & set(rust_body)):
            if go_body[key] == rust_body[key]:
                continue
            if key in allowed:
                declared.append(
                    f"body[{key!r}]  oracle={go_body[key]!r}  "
                    f"dvls-cli={rust_body[key]!r}\n        reason: {allowed[key]}"
                )
                continue
            errors.append(
                f"{fmt(ident)}\n"
                f"      body[{key!r}]  oracle={go_body[key]!r}  dvls-cli={rust_body[key]!r}"
            )
        for key in sorted(set(go_body) - set(rust_body)):
            notes.append(f"{fmt(ident)}  oracle-only body key {key!r} = {go_body[key]!r}")
        for key in sorted(set(rust_body) - set(go_body)):
            notes.append(f"{fmt(ident)}  dvls-cli-only body key {key!r} = {rust_body[key]!r}")
    return errors, notes, declared


def main():
    args, allowed, ignored = [], {}, []
    argv = sys.argv[1:]
    i = 0
    while i < len(argv):
        if argv[i] == "--ignore":
            i += 1
            method, _, prefix = argv[i].partition(":")
            ignored.append((method, prefix))
        elif argv[i] == "--allow":
            i += 1
            key, _, reason = argv[i].partition("=")
            allowed[key] = reason or "(no reason given)"
        elif argv[i] == "--allow-auth":
            i += 1
            global ALLOW_AUTH
            ALLOW_AUTH = argv[i] or "(no reason given)"
        else:
            args.append(argv[i])
        i += 1

    if len(args) != 2:
        print(
            "usage: tracediff.py [--allow KEY=REASON] [--allow-auth REASON] [--ignore M:PATH]... <oracle-trace> <dvls-cli-trace>",
            file=sys.stderr,
        )
        return 2

    go_lines, rust_lines = load(args[0]), load(args[1])

    def excluded(line):
        return any(line["method"] == m and line["path"].startswith(p) for m, p in ignored)

    dropped = sum(1 for l in go_lines + rust_lines if excluded(l))
    go_lines = [l for l in go_lines if not excluded(l)]
    rust_lines = [l for l in rust_lines if not excluded(l)]
    if ignored:
        print(f"excluded from comparison ({dropped} calls) — go-dvls has no equivalent:")
        for m, p in ignored:
            print(f"    {m} {p}*")
    if ALLOW_AUTH:
        print("the auth header is NOT compared:")
        print(f"    reason: {ALLOW_AUTH}")
    go_ids = Counter(identity(l) for l in go_lines)
    rust_ids = Counter(identity(l) for l in rust_lines)

    missing = go_ids - rust_ids
    extra = rust_ids - go_ids

    body_errors, body_notes, declared = compare_bodies(go_lines, rust_lines, allowed)

    ok = True
    if missing:
        ok = False
        print("calls the oracle makes and dvls-cli does not:")
        for ident, n in sorted(missing.items()):
            print(f"    {n}x  {fmt(ident)}")
    if extra:
        ok = False
        print("calls dvls-cli makes and the oracle does not:")
        for ident, n in sorted(extra.items()):
            print(f"    {n}x  {fmt(ident)}")
    if body_errors:
        ok = False
        print("request bodies disagree on a shared field:")
        for e in body_errors:
            print(f"    {e}")

    if declared:
        print("declared divergences from the reference implementation:")
        for d in sorted(set(declared)):
            print(f"    {d}")
    if body_notes:
        print("notes (not failures):")
        for n in sorted(set(body_notes)):
            print(f"    {n}")

    if ok:
        print(f"traces agree: {sum(go_ids.values())} calls, identical call set")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
