# Builds compact CID -> Unicode tables from Adobe's Uni*-UTF16-H CMaps
# (cmap-resources, BSD-3-Clause).
# Usage: python3 -I gen_cid.py <UniXX-UTF16-H> <out.bin>
# Output: zlib( varint stream ): per run of consecutive CIDs mapping to
# consecutive code points: [cid gap from the previous run's end]
# [zigzag(code point - previous run's last code point - 1)] [run length].
import re, sys, zlib
src, out = sys.argv[1], sys.argv[2]
text = open(src, encoding='latin-1').read()

def u16(h):
    return bytes.fromhex(h).decode('utf-16-be')

def bad(cp):
    # Compatibility ideographs, private use, Kangxi / CJK radicals: the
    # unified ideograph or a regular character is preferred.
    return (0xF900 <= cp <= 0xFAFF or 0xE000 <= cp <= 0xF8FF
            or 0x2F800 <= cp <= 0x2FA1F or 0x2E80 <= cp <= 0x2FDF)

m = {}
def put(cid, s):
    if len(s) != 1:
        return
    cp = ord(s)
    cur = m.get(cid)
    if cur is None or (bad(cur) and not bad(cp)):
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
    if runs and runs[-1][0] + runs[-1][2] == c and runs[-1][1] + runs[-1][2] == m[c]:
        runs[-1][2] += 1
    else:
        runs.append([c, m[c], 1])

def varint(n):
    o = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            o.append(b | 0x80)
        else:
            o.append(b)
            return bytes(o)

raw = bytearray()
prev_end, prev_cp = 0, -1
for c, u, n in runs:
    d = u - prev_cp - 1
    z = (d << 1) if d >= 0 else ((-d << 1) - 1)
    raw += varint(c - prev_end) + varint(z) + varint(n)
    prev_end, prev_cp = c + n, u + n - 1
data = zlib.compress(bytes(raw), 9)
open(out, 'wb').write(data)
old = b''.join(c.to_bytes(2, 'little') + u.to_bytes(4, 'little') + n.to_bytes(2, 'little') for c, u, n in runs)
print(src, len(m), 'cids', len(runs), 'runs', len(raw), 'raw', len(data), 'deflated (old format', len(zlib.compress(old, 9)), ') max cid', max(cids))
for probe in sys.argv[3:]:
    p = int(probe)
    print(' ', p, hex(m.get(p, 0)), chr(m[p]) if p in m else '-')
