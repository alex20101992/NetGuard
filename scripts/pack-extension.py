"""
Împachetează extensia NetGuard (dosarul extension/):
  • publish/extension/netguard-extension.zip  – pentru Chrome Web Store / Edge Add-ons (fără câmpul „key”)
  • dashboard/public/ext/netguard.crx + update.xml – extensia semnată (CRX3) găzduită de serverul NetGuard
    (https://<server>/ext/update.xml, generat de server), pentru instalarea forțată pe stațiile din domeniu / gestionate MDM.
Cheia privată: extension-key/netguard-extension.pem (păstreaz-o în siguranță: din ea rezultă ID-ul extensiei).
Dacă lipsește (ex. ai descărcat proiectul de pe GitHub), e generată una nouă: manifestul primește cheia publică nouă,
iar ID-ul nou trebuie pus în dashboard (Verificare linkuri → ID extensie). Nu publica niciodată fișierul .pem.
Necesită openssl (inclus în Git for Windows).
Utilizare: python scripts/pack-extension.py
"""
import hashlib, io, json, os, shutil, struct, subprocess, sys, tempfile, zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "extension")
KEY = os.path.join(ROOT, "extension-key", "netguard-extension.pem")
OUT_STORE = os.path.join(ROOT, "publish", "extension")
OUT_HOSTED = os.path.join(ROOT, "dashboard", "public", "ext")


def openssl():
    for c in [shutil.which("openssl"), r"C:\Program Files\Git\usr\bin\openssl.exe", r"C:\Program Files\Git\mingw64\bin\openssl.exe"]:
        if c and os.path.exists(c):
            return c
    sys.exit("openssl nu a fost găsit (instalează Git for Windows sau adaugă openssl în PATH)")


def zip_dir(skip_key):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for base, _, files in os.walk(SRC):
            for f in sorted(files):
                full = os.path.join(base, f)
                rel = os.path.relpath(full, SRC).replace("\\", "/")
                data = open(full, "rb").read()
                if rel == "manifest.json" and skip_key:
                    m = json.loads(data)
                    m.pop("key", None)
                    data = json.dumps(m, ensure_ascii=False, indent=2).encode("utf-8")
                z.writestr(rel, data)
    return buf.getvalue()


def varint(n):
    out = b""
    while True:
        b = n & 0x7F
        n >>= 7
        out += bytes([b | (0x80 if n else 0)])
        if not n:
            return out


def field(num, data):
    return varint((num << 3) | 2) + varint(len(data)) + data


def ensure_key(ssl):
    """Cheie nouă (RSA 2048) dacă nu există; manifestul primește cheia publică, ca ID-ul să fie același și la „Load unpacked”."""
    if os.path.exists(KEY):
        return
    os.makedirs(os.path.dirname(KEY), exist_ok=True)
    subprocess.run([ssl, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", KEY], check=True, capture_output=True)
    pub = subprocess.run([ssl, "rsa", "-in", KEY, "-pubout", "-outform", "DER"], capture_output=True, check=True).stdout
    import base64
    ext_id = "".join(chr(ord("a") + int(c, 16)) for c in hashlib.sha256(pub).digest()[:16].hex())
    mpath = os.path.join(SRC, "manifest.json")
    m = json.load(open(mpath, encoding="utf-8"))
    m["key"] = base64.b64encode(pub).decode()
    with open(mpath, "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(m, ensure_ascii=False, indent=2) + "\n")
    open(os.path.join(os.path.dirname(KEY), "extension-id.txt"), "w").write(ext_id + "\n")
    print(f"Cheie nouă a extensiei creată: {KEY}  (NU o publica; fă backup)")
    print(f"ID-ul nou al extensiei: {ext_id}  -> pune-l în dashboard: Verificare linkuri -> ID extensie")


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ssl = openssl()
    ensure_key(ssl)
    manifest = json.load(open(os.path.join(SRC, "manifest.json"), encoding="utf-8"))
    version = manifest["version"]
    os.makedirs(OUT_STORE, exist_ok=True)
    os.makedirs(OUT_HOSTED, exist_ok=True)

    open(os.path.join(OUT_STORE, "netguard-extension.zip"), "wb").write(zip_dir(skip_key=True))

    pub = subprocess.run([ssl, "rsa", "-in", KEY, "-pubout", "-outform", "DER"], capture_output=True, check=True).stdout
    crx_id = hashlib.sha256(pub).digest()[:16]
    ext_id = "".join(chr(ord("a") + int(c, 16)) for c in crx_id.hex())
    archive = zip_dir(skip_key=False)
    signed_data = field(1, crx_id)
    to_sign = b"CRX3 SignedData\x00" + struct.pack("<I", len(signed_data)) + signed_data + archive
    with tempfile.NamedTemporaryFile(delete=False) as t:
        t.write(to_sign)
        tmp = t.name
    try:
        sig = subprocess.run([ssl, "dgst", "-sha256", "-sign", KEY, tmp], capture_output=True, check=True).stdout
    finally:
        os.remove(tmp)
    header = field(2, field(1, pub) + field(2, sig)) + varint((10000 << 3) | 2) + varint(len(signed_data)) + signed_data
    crx = b"Cr24" + struct.pack("<II", 3, len(header)) + header + archive
    open(os.path.join(OUT_HOSTED, "netguard.crx"), "wb").write(crx)

    # Serverul NetGuard generează /ext/update.xml cu propria adresă (din version.json)
    json.dump({"id": ext_id, "version": version}, open(os.path.join(OUT_HOSTED, "version.json"), "w"))
    old = os.path.join(OUT_HOSTED, "update.xml")
    if os.path.exists(old):
        os.remove(old)
    print(f"Extensia {version}, ID {ext_id}")
    print(f"  magazin:  {os.path.join(OUT_STORE, 'netguard-extension.zip')}")
    print(f"  găzduită: {os.path.join(OUT_HOSTED, 'netguard.crx')} (servită de NetGuard la /ext/update.xml după compilarea dashboard-ului)")


if __name__ == "__main__":
    main()
