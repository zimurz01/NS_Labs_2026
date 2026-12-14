import struct

PCAP = r"C:\Users\Simone\Desktop\NSLabs\Lab04\Task 1\capture-3.pcap"
ADV_AA = 0x8E89BED6
TARGET = "ENV-MeetingRoom"
LOG_UUID = "6e400001-b5a3-f393-e0a9-e50e24dc4179"


def packets(path):
    d = open(path, "rb").read()
    assert struct.unpack("<I", d[:4])[0] == 0xA1B2C3D4
    off = 24
    while off < len(d):
        _, _, incl, _ = struct.unpack("<IIII", d[off:off + 16])
        yield d[off + 16:off + 16 + incl]
        off += 16 + incl


def mac(b):
    return ":".join(f"{x:02x}" for x in b[::-1])


def uuid128(b):
    h = b[::-1].hex()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"


def ad_name(data):
    i = 0
    while i < len(data):
        ln = data[i]
        if ln == 0:
            break
        if data[i + 1] in (0x08, 0x09):
            return data[i + 2:i + 1 + ln].decode(errors="replace")
        i += 1 + ln
    return None


names, conn_aa, l2cap_buf, att = {}, {}, {}, {}

for pkt in packets(PCAP):
    ll = pkt[10:]
    aa = struct.unpack("<I", ll[:4])[0]
    hdr, ln = ll[4], ll[5]
    pl = ll[6:6 + ln]
    if aa == ADV_AA:
        ptype = hdr & 0x0F
        if ptype == 0x0:
            n = ad_name(pl[6:])
            if n:
                names[mac(pl[:6])] = n
        elif ptype == 0x5:
            adva = mac(pl[6:12])
            new_aa = struct.unpack("<I", pl[12:16])[0]
            conn_aa[new_aa] = adva
            print(f"[CONNECT_IND] InitA={mac(pl[:6])} AdvA={adva} ({names.get(adva)}) -> AA=0x{new_aa:08x}")
        continue
    llid = hdr & 0x03
    if ln == 0 or llid == 3:
        continue
    buf = l2cap_buf.setdefault(aa, bytearray())
    if llid == 2:
        buf[:] = pl
    else:
        buf += pl
    if len(buf) >= 4:
        l_len, cid = struct.unpack("<HH", buf[:4])
        if len(buf) >= 4 + l_len:
            if cid == 0x0004:
                att.setdefault(aa, []).append(bytes(buf[4:4 + l_len]))
            buf.clear()

target_aa = [a for a, adv in conn_aa.items() if names.get(adv) == TARGET]
assert len(target_aa) == 1, target_aa
taa = target_aa[0]
print(f"\nConnessione di {TARGET}: AA=0x{taa:08x}, {len(att[taa])} PDU ATT")

log_handle = None
for p in att[taa]:
    if p[0] == 0x09:
        elen = p[1]
        for i in range(2, len(p), elen):
            e = p[i:i + elen]
            decl_h, props, val_h = struct.unpack("<HBH", e[:5])
            u = e[5:]
            us = uuid128(u) if len(u) == 16 else f"0x{struct.unpack('<H', u)[0]:04x}"
            print(f"  char decl 0x{decl_h:04x} props=0x{props:02x} value=0x{val_h:04x} uuid={us}")
            if us == LOG_UUID:
                log_handle = val_h
print(f"\nHandle di Log Data: 0x{log_handle:04x}")

chunks = {}
for p in att[taa]:
    if p[0] == 0x1B and struct.unpack("<H", p[1:3])[0] == log_handle:
        seq = struct.unpack("<H", p[3:5])[0]
        chunks.setdefault(seq, p[5:])
print(f"{len(chunks)} frammenti unici, seq {min(chunks)}..{max(chunks)}")
missing = set(range(min(chunks), max(chunks) + 1)) - set(chunks)
if missing:
    print("MANCANTI:", sorted(missing))
log = b"".join(chunks[s] for s in sorted(chunks)).decode(errors="replace")
print("\n" + log)