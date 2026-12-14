import struct

d = open('capture-3.pcap','rb').read()
off = 24
pkts = []
while off + 16 <= len(d):
    incl = struct.unpack('<I', d[off+8:off+12])[0]
    off += 16
    pkts.append(d[off:off+incl])
    off += incl

def encbody(idx):
    raw = pkts[idx]
    rtlen = struct.unpack('<H', raw[2:4])[0]
    body = raw[rtlen:]
    fc = struct.unpack('<H', body[0:2])[0]
    fsub=(fc>>4)&0xf; tods=(fc>>8)&1; fromds=(fc>>9)&1
    hdr=24
    if tods and fromds: hdr+=6
    if fsub>=8: hdr+=2
    return body[hdr+8:]

known = open('expense-form.txt','rb').read()
C_A = encbody(191)
C_B = encbody(424)

HDR = 48
ks = bytes(a ^ b for a,b in zip(C_A[HDR:HDR+len(known)], known))
plain_B = bytes(a ^ b for a,b in zip(C_B[HDR:], ks))

print("len expense-form:", len(known))
print("C_A len:", len(C_A), " C_B len:", len(C_B))
print("recovered bytes:", len(plain_B))
print("="*60)
print(plain_B.decode('latin-1'))
print("="*60)
import re
m = re.search(rb'netsec\{[^}]*\}', plain_B)
print("FLAG:", m.group().decode() if m else "not in this frame")
