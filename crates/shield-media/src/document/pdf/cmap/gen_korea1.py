# Builds the compact Adobe-Korea1 CID -> Unicode table from Adobe's
# UniKS-UTF16-H CMap (cmap-resources, BSD-3-Clause).
# Output: deflate( repeated [cid_start u16 LE][unicode_start u32 LE][len u16 LE] )
import re, sys, zlib
src, out = sys.argv[1], sys.argv[2]
text = open(src, encoding='latin-1').read()
def u16(h):
    b = bytes.fromhex(h)
    s = b.decode('utf-16-be')
    return s
m = {}
def put(cid, s):
    if len(s) != 1:
        return
    cp = ord(s)
    bad = 0xF900 <= cp <= 0xFAFF or 0xE000 <= cp <= 0xF8FF or 0x2F800 <= cp <= 0x2FA1F
    cur = m.get(cid)
    if cur is None:
        m[cid] = cp
        return
    cbad = 0xF900 <= cur <= 0xFAFF or 0xE000 <= cur <= 0xF8FF or 0x2F800 <= cur <= 0x2FA1F
    if cbad and not bad:
        m[cid] = cp
for block in re.findall(r'begincidrange(.*?)endcidrange', text, re.S):
    for lo, hi, cid in re.findall(r'<([0-9a-fA-F]+)>\s*<([0-9a-fA-F]+)>\s*(\d+)', block):
        a, b = u16(lo), u16(hi)
        if len(a) != 1 or len(b) != 1:
            continue
        for k in range(ord(b) - ord(a) + 1):
            put(int(cid) + k, chr(ord(a) + k))
for block in re.findall(r'begincidchar(.*?)endcidchar', text, re.S):
    for u, cid in re.findall(r'<([0-9a-fA-F]+)>\s*(\d+)', block):
        put(int(cid), u16(u))
cids = sorted(m)
runs = []
for c in cids:
    if runs and runs[-1][0] + runs[-1][2] == c and runs[-1][1] + runs[-1][2] == m[c] and runs[-1][2] < 65535:
        runs[-1][2] += 1
    else:
        runs.append([c, m[c], 1])
raw = b''.join(c.to_bytes(2, 'little') + u.to_bytes(4, 'little') + n.to_bytes(2, 'little') for c, u, n in runs)
open(out, 'wb').write(zlib.compress(raw, 9))
print(len(m), 'cids', len(runs), 'runs', len(raw), 'raw', len(zlib.compress(raw, 9)), 'deflated', 'max cid', max(cids))
for probe in (1, 34, 1086, 2073, 1245, 3000):
    print(probe, hex(m.get(probe, 0)), chr(m[probe]) if probe in m else '-')
