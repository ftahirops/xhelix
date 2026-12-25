import json, collections, sys
since = sys.argv[1]
c = collections.Counter()
for l in open('/var/log/xhelix/alerts.jsonl'):
    try: a = json.loads(l)
    except Exception: continue
    ev = a.get('event', {}); t = ev.get('tags', {})
    if ev.get('time', '') < since: continue
    k = (a.get('rule_id'), t.get('src_workload') or t.get('cage_workload') or ev.get('comm'))
    c[k] += 1
for k, v in sorted(c.items(), key=lambda x: str(x)): print(v, k)
