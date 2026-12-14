import struct, sys, re
from collections import defaultdict, Counter

NAT = '198.51.100.7'


def packets(path):
    d = open(path, 'rb').read()
    magic = struct.unpack('<I', d[:4])[0]
    e = '<' if magic in (0xa1b2c3d4, 0xa1b23c4d) else '>'
    div = 1e9 if magic in (0xa1b23c4d, 0x4d3cb2a1) else 1e6
    off = 24
    while off + 16 <= len(d):
        sec, frac, caplen, _ = struct.unpack(e + 'IIII', d[off:off+16]); off += 16
        ip = d[off+14:off+caplen]; off += caplen          # salto l'header Ethernet
        if ip[0] >> 4 != 4 or ip[9] != 6:                 # solo IPv4/TCP
            continue
        tcp = ip[(ip[0] & 15) * 4:]
        sp, dp = struct.unpack('>HH', tcp[:4])
        doff = (tcp[12] >> 4) * 4
        opts, tsval, i = tcp[20:doff], None, 0
        while i < len(opts):
            k = opts[i]
            if k == 0: break
            if k == 1: i += 1; continue
            if k == 8: tsval = struct.unpack('>I', opts[i+2:i+6])[0]
            i += opts[i+1]
        yield dict(t=sec + frac/div, src='.'.join(map(str, ip[12:16])),
                   sp=sp, dp=dp, tsval=tsval, pay=tcp[doff:])

conns = defaultdict(list)
for p in packets(sys.argv[1]):
    conns[p['sp'] if p['src'] == NAT else p['dp']].append(p)

rows = []
for port, ps in conns.items():
    cli = [p for p in ps if p['src'] == NAT]
    req = b''.join(p['pay'] for p in cli)
    first_ts = next(((p['t'], p['tsval']) for p in cli if p['tsval'] is not None), None)
    rows.append(dict(port=port, ts=first_ts,
                     line=req.split(b'\r\n')[0].decode(errors='replace'),
                     xtrace=[(int(n), h.decode()) for n, h in
                             re.findall(rb'X-Trace: *(\d+)-([0-9a-fA-F]{6})', req)]))
T0 = min(p['t'] for ps in conns.values() for p in ps)
with_ts = [r for r in rows if r['ts']]
print(f'Connessioni: {len(rows)}  con timestamp: {len(with_ts)}  senza: {len(rows)-len(with_ts)}')


anchor = next(r for r in rows if r['line'].startswith('POST /admin/login'))
t_a, v_a = anchor['ts']
print(f'Anchor: porta {anchor["port"]}, t = {t_a-T0:.1f} s, TSval = {v_a}')


slopes = {r['port']: (r['ts'][1] - v_a) / (r['ts'][0] - t_a) for r in with_ts if r is not anchor}
hist = Counter(round(s) for s in slopes.values())
print('Pendenze piu frequenti:', hist.most_common(4))
hz = hist.most_common(1)[0][0]
print(f'=> hz del PC admin = {hz} tick/s')


def residual(r):
    t, v = r['ts']
    return v - (v_a + hz * (t - t_a))
admin = sorted((r for r in with_ts if abs(residual(r)) < 0.2 * hz), key=lambda r: r['ts'][0])
print(f'\nConnessioni sulla retta dell\'admin: {len(admin)}')
for r in admin:
    print(f"  porta {r['port']}  t={r['ts'][0]-T0:7.1f}s  TSval={r['ts'][1]}  "
          f"residuo={residual(r):+5.0f}  {r['line'][:28]:28} {r['xtrace']}")


pieces = {}
for r in admin:
    for n, h in r['xtrace']:
        assert pieces.setdefault(n, h) == h, f'pezzo {n} in conflitto'
assert sorted(pieces) == list(range(1, 9)), 'mancano pezzi'
print('\nPezzi:', ' '.join(f'{n}:{pieces[n]}' for n in range(1, 9)))
print('FLAG: netsec{' + ''.join(pieces[n] for n in range(1, 9)) + '}')


try:
    import matplotlib; matplotlib.use('Agg')
    import matplotlib.pyplot as plt
except ImportError:
    sys.exit(0)
ink, ink2, grid, surf = '#0b0b0b', '#52514e', '#e4e3df', '#fcfcfb'
blue, orange, grey = '#2a78d6', '#eb6834', '#b4b2ab'
adm = {r['port'] for r in admin}
others = [r for r in with_ts if r['port'] not in adm]
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 5), facecolor=surf)
for ax in (ax1, ax2):
    ax.set_facecolor(surf); ax.grid(color=grid, lw=0.8); ax.set_axisbelow(True)
    for s in ('top', 'right'): ax.spines[s].set_visible(False)
    for s in ('left', 'bottom'): ax.spines[s].set_color(ink2)
    ax.tick_params(colors=ink2)
# A: vista completa TSval vs tempo
ax1.scatter([r['ts'][0]-T0 for r in others], [r['ts'][1]/1e9 for r in others],
            s=18, color=grey, label='altri PC', zorder=2)
ax1.scatter([r['ts'][0]-T0 for r in admin], [r['ts'][1]/1e9 for r in admin],
            s=26, color=blue, edgecolor=surf, lw=1, label='PC admin', zorder=3)
ax1.scatter([t_a-T0], [v_a/1e9], s=140, marker='*', color=orange, edgecolor=ink, lw=0.6,
            label='anchor (POST /admin/login)', zorder=4)
ax1.set_title('A - TSval del SYN nel tempo (ogni banda = un clock)', color=ink, loc='left')
ax1.set_xlabel('tempo dalla prima connessione [s]', color=ink2)
ax1.set_ylabel('TSval [miliardi di tick]', color=ink2)
ax1.legend(frameon=False, labelcolor=ink2)
# B: residuo rispetto alla retta dell'admin (zoom)
near = [r for r in with_ts if abs(residual(r)) < 6e5]
ax2.axhline(0, color=blue, lw=2, zorder=1)
ax2.scatter([r['ts'][0]-T0 for r in near if r['port'] not in adm],
            [residual(r)/1e3 for r in near if r['port'] not in adm],
            s=18, color=grey, label='altri PC (retta parallela: stesso hz, boot diverso)', zorder=2)
ax2.scatter([r['ts'][0]-T0 for r in admin], [residual(r)/1e3 for r in admin],
            s=26, color=blue, edgecolor=surf, lw=1, label='PC admin (residuo ~ 0)', zorder=3)
ax2.scatter([t_a-T0], [0], s=140, marker='*', color=orange, edgecolor=ink, lw=0.6, zorder=4)
ax2.set_title(f'B - TSval meno retta admin (hz = {hz})', color=ink, loc='left')
ax2.set_xlabel('tempo dalla prima connessione [s]', color=ink2)
ax2.set_ylabel('residuo [migliaia di tick]', color=ink2)
ax2.legend(frameon=False, labelcolor=ink2, loc='center right')
fig.tight_layout()
fig.savefig('ts_plot.png', dpi=130, facecolor=surf)
print('Grafico salvato in ts_plot.png')

