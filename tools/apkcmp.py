# tools/apkcmp.py (release/sign.sh, SPEC row 12) SIGNED UNSIGNED: every entry of UNSIGNED is in SIGNED with the same name, method, CRC and raw (compressed)
# bytes; SIGNED holds nothing else but the JAR-signature entries META-INF/*.SF, *.RSA|*.EC|*.DSA, MANIFEST.MF.
import sys, zipfile, re
def raw(z, i):
    f = z.fp; f.seek(i.header_offset); h = f.read(30)
    n, e = int.from_bytes(h[26:28], 'little'), int.from_bytes(h[28:30], 'little')
    f.seek(i.header_offset + 30 + n + e); return f.read(i.compress_size)
s, u = zipfile.ZipFile(sys.argv[1]), zipfile.ZipFile(sys.argv[2])
si = {i.filename: i for i in s.infolist()}; bad = 0
for i in u.infolist():
    j = si.pop(i.filename, None)
    if j is None: print("missing in signed:", i.filename); bad += 1; continue
    if (i.compress_type, i.CRC, i.file_size) != (j.compress_type, j.CRC, j.file_size) or raw(u, i) != raw(s, j):
        print("differs:", i.filename); bad += 1
for n in si:
    if re.fullmatch(r'META-INF/([^/]+\.(SF|RSA|EC|DSA)|MANIFEST\.MF)', n): print("signature entry:", n)
    else: print("extra in signed:", n); bad += 1
print(f"apkcmp {'PASS' if not bad else 'FAIL'} {len(u.infolist())} entries compared, {bad} differ")
sys.exit(1 if bad else 0)
