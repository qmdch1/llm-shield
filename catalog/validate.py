"""Catalog validation: python3 -I catalog/validate.py [path to catalog_dedup.jsonl]

- JSONL format, field set, enum values, unique uid
- parent_uid exists and is not self-referential
- defenses reference only numbers present in docs/05
- coverage matches defenses and proxy_stage
- (optional) every uid in catalog_dedup.jsonl is present
"""
import json, re, sys, os
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIELDS = ["uid", "name", "aliases", "parent_uid", "category", "proxy_stage", "is_umbrella",
          "mechanism", "first_seen", "refs", "sources", "verification", "defenses", "coverage", "gap_reason"]
STAGES = {"inbound", "tool", "response", "egress", "transport", "out_of_scope", "infra"}
COVERAGE = {"mvp", "v1", "v2", "gap", "out_of_scope"}
VERIF = {"verified", "secondary", "unverified"}
errs = []

def err(m):
    errs.append(m)

doc = open(os.path.join(ROOT, "docs", "05-defense-techniques.md"), encoding="utf-8").read()
dstage = {int(m.group(1)): m.group(2) for m in re.finditer(r"^\| (\d+) \|.*\| (M|1|2) \|$", doc, re.M)}
rank = {"M": 0, "1": 1, "2": 2}
name = {"M": "mvp", "1": "v1", "2": "v2"}

rows = []
with open(os.path.join(ROOT, "catalog", "attacks.jsonl"), encoding="utf-8") as f:
    for i, line in enumerate(f, 1):
        try:
            rows.append(json.loads(line))
        except Exception as e:
            err(f"line {i}: invalid JSON ({e})")
uids = [r.get("uid") for r in rows]
for u, c in Counter(uids).items():
    if c > 1:
        err(f"duplicate uid: {u}")
uidset = set(uids)
for r in rows:
    u = r.get("uid")
    if list(r.keys()) != FIELDS:
        err(f"{u}: fields mismatch")
        continue
    if r["proxy_stage"] not in STAGES: err(f"{u}: bad proxy_stage")
    if r["coverage"] not in COVERAGE: err(f"{u}: bad coverage")
    if r["verification"] not in VERIF: err(f"{u}: bad verification")
    if r["first_seen"] is not None and not re.fullmatch(r"\d{4}-\d{2}", r["first_seen"]): err(f"{u}: bad first_seen")
    if not r["sources"] or len(set(r["sources"])) != len(r["sources"]): err(f"{u}: sources empty or duplicated")
    if r["parent_uid"] is not None and (r["parent_uid"] not in uidset or r["parent_uid"] == u): err(f"{u}: bad parent_uid")
    if not isinstance(r["is_umbrella"], bool): err(f"{u}: is_umbrella not bool")
    ds = []
    for d in r["defenses"]:
        m = re.fullmatch(r"D(\d+)", d)
        if not m or int(m.group(1)) not in dstage:
            err(f"{u}: unknown defense {d}")
        else:
            ds.append(int(m.group(1)))
    if r["proxy_stage"] in ("out_of_scope", "infra"):
        exp = "out_of_scope"
        if ds: err(f"{u}: out-of-scope item has defenses")
    elif not ds:
        exp = "gap"
    else:
        exp = name[min((dstage[d] for d in ds), key=lambda s: rank[s])]
    if r["coverage"] != exp: err(f"{u}: coverage {r['coverage']} != expected {exp}")
    if (r["coverage"] == "gap") != bool(r["gap_reason"]): err(f"{u}: gap_reason mismatch")

# Defense technique numbers must be contiguous starting from 1
if sorted(dstage) != list(range(1, max(dstage) + 1)): err("docs/05 defense numbers are not contiguous")

if len(sys.argv) > 1:
    for line in open(sys.argv[1], encoding="utf-8"):
        u = json.loads(line)["uid"]
        if u not in uidset: err(f"missing uid from dedup: {u}")

print(f"rows={len(rows)} defenses_in_doc={len(dstage)} coverage={dict(Counter(r['coverage'] for r in rows))}")
if errs:
    print("FAIL", len(errs))
    for e in errs[:50]: print(" ", e)
    sys.exit(1)
print("OK")
