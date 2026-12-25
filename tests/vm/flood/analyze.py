#!/usr/bin/env python3
"""Summarise a memrun.py samples.csv: peak RSS per flood, CPU cost per flood+drain, and the tracking series."""
import csv, sys

rows = list(csv.DictReader(open(sys.argv[1])))
mb = lambda v: int(v) // 1024
by = {}
for r in rows:
    by.setdefault(r["phase"], []).append(r)
print("phase      n   rssMin rssMax  heapInuseMax(MB)  cpu_s(first->last)")
for ph, rs in by.items():
    rss = [int(x["rss_kb"]) for x in rs]
    hi = [int(x["heap_inuse"]) // 2**20 for x in rs]
    print("%-9s %4d %6d %6d  %6d           %s -> %s" % (ph, len(rs), mb(min(rss)), mb(max(rss)), max(hi), rs[0]["cpu_s"], rs[-1]["cpu_s"]))
tr = by.get("track", [])
if tr:
    print("tracking series (t_s, RSS MB, HeapInuse MB, HeapAlloc MB, cpu_s):")
    for r in tr:
        print("  %7s %5d %5d %5d %s" % (r["t"], mb(r["rss_kb"]), int(r["heap_inuse"]) // 2**20, int(r["heap_alloc"]) // 2**20, r["cpu_s"]))
