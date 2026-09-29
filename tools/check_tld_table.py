#!/usr/bin/env python3
"""Check src/pcfg_tld_table.c is the shape the lookup needs.

The table is binary searched, so an entry out of order is an entry that is never found - the
kind of fault that costs one TLD and nothing else, and so goes unnoticed. IANA's list is not
pinnable the way the Go toolchain pins the Unicode data, so this checks the committed table
against itself rather than against a fetch that moves on their schedule.
"""
import re, sys

path = sys.argv[1] if len(sys.argv) > 1 else "src/pcfg_tld_table.c"
s = open(path, encoding="ascii").read()

items = re.findall(r'"([a-z0-9-]*)",', s)
cnt = int(re.search(r"pcfg_tld_cnt\s*=\s*(\d+)", s).group(1))
mx = int(re.search(r"pcfg_tld_maxlen\s*=\s*(\d+)", s).group(1))

bad = []
if len(items) != cnt:
    bad.append("pcfg_tld_cnt says %d, the table holds %d" % (cnt, len(items)))
if len(set(items)) != len(items):
    bad.append("the table holds duplicates")
if items != sorted(items):
    first = next(i for i in range(len(items) - 1) if items[i] >= items[i + 1])
    bad.append("not sorted at %r before %r, so the binary search cannot reach every entry"
               % (items[first], items[first + 1]))
if items and (max(len(t) for t in items) != mx):
    bad.append("pcfg_tld_maxlen says %d, the longest entry is %d"
               % (mx, max(len(t) for t in items)))
if any(len(t) < 2 for t in items):
    bad.append("the table holds an entry shorter than two characters")

for b in bad:
    print("::error::%s: %s" % (path, b))

if not bad:
    print("%s: %d entries, sorted, unique, longest %d" % (path, len(items), mx))

sys.exit(1 if bad else 0)
