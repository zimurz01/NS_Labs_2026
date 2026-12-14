import hashlib, hmac, struct, re
from cryptography.hazmat.primitives.ciphers.aead import AESCCM

PCAP = 'capture-3.pcap'
SSID = b'Acme-WiFi'
PW   = b'Acme668783'
AP   = bytes.fromhex('001a1ec6fb56')
STATIONS = [bytes.fromhex('f01898c0a4ef'), bytes.fromhex('a483e7a33b67')]

def iter_dot11(path):
    d = open(path, 'rb').read(); off = 24
    while off + 16 <= len(d):
        incl = struct.unpack('<IIII', d[off:off+16])[2]; off += 16
        pkt = d[off:off+incl]; off += incl
        if len(pkt) >= 4:
            yield pkt[struct.unpack('<H', pkt[2:4])[0]:]

def eapol_key(f):
    if len(f) < 2 or ((f[0] >> 2) & 3) != 2:
        return None
    hdr = 24 + (2 if (f[0] >> 4) & 0x8 else 0)
    p = f[hdr:]
    if p[:6] != b'\xaa\xaa\x03\x00\x00\x00' or p[6:8] != b'\x88\x8e':
        return None
    x = p[8:]; ln = struct.unpack('>H', x[2:4])[0]; body = x[4:4+ln]
    ki = struct.unpack('>H', body[1:3])[0]
    return ki, f[4:10], f[10:16], body[13:45]

def prf(pmk, B, n):
    r = b''; i = 0
    while len(r) < n:
        r += hmac.new(pmk, b"Pairwise key expansion" + b'\x00' + B + bytes([i]), hashlib.sha1).digest(); i += 1
    return r[:n]

anonce = {}; snonce = {}
for f in iter_dot11(PCAP):
    k = eapol_key(f)
    if not k:
        continue
    ki, a1, a2, nonce = k
    for sta in STATIONS:
        if a2 == AP and a1 == sta and (ki & 0x080) and not (ki & 0x100):
            anonce[sta] = nonce
        elif a2 == sta and (ki & 0x100) and not (ki & 0x200) and (ki & 0x008):
            snonce[sta] = nonce

pmk = hashlib.pbkdf2_hmac('sha1', PW, SSID, 4096, 32)
TK = {}
for sta in STATIONS:
    if sta in anonce and sta in snonce:
        B = min(AP, sta) + max(AP, sta) + min(anonce[sta], snonce[sta]) + max(anonce[sta], snonce[sta])
        TK[sta.hex()] = prf(pmk, B, 48)[32:48]

def decrypt(f, tk):
    fc = struct.unpack('<H', f[0:2])[0]
    subtype = (fc >> 4) & 0xf; tods = fc & 1; fromds = (fc >> 1) & 1
    hdr = 24 + (6 if tods and fromds else 0)
    tid = 0
    if subtype & 0x8:
        tid = struct.unpack('<H', f[hdr:hdr+2])[0] & 0x0f; hdr += 2
    a1, a2, a3 = f[4:10], f[10:16], f[16:22]
    c = f[hdr:hdr+8]
    pn = bytes([c[7], c[6], c[5], c[4], c[1], c[0]])
    nonce = bytes([tid]) + a2 + pn
    sc = struct.unpack('<H', f[22:24])[0] & 0x000f
    aad = bytes([f[0] & 0x8f, f[1] & 0xc7]) + a1 + a2 + a3 + struct.pack('<H', sc)
    if tods and fromds:
        aad += f[24:30]
    if subtype & 0x8:
        aad += bytes([tid, 0])
    return AESCCM(tk, 8).decrypt(nonce, f[hdr+8:], aad)

for f in iter_dot11(PCAP):
    if len(f) < 2 or ((f[0] >> 2) & 3) != 2 or not (f[1] & 0x40):
        continue
    a1, a2 = f[4:10].hex(), f[10:16].hex()
    sta = a2 if a2 in TK else (a1 if a1 in TK else None)
    if not sta:
        continue
    try:
        pt = decrypt(f, TK[sta])
    except Exception:
        continue
    m = re.search(rb'netsec\{[^}]*\}', pt)
    if m:
        print('STA', sta, '->', m.group().decode())
        break
