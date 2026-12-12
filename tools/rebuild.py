#!/usr/bin/env python3
"""Re-encrypt the page payload and song with a fresh salt/IV (AES-256-GCM, PBKDF2-SHA256 @ 600k).

Run this after editing content: it decrypts the current index.html with the passcode,
re-encrypts it with new random values, strips photo metadata, re-encrypts the song,
and rewrites the CSP script hash.

    python3 tools/rebuild.py index.html <song>.bin out/ 'the-passcode'

The passcode is only ever passed on the command line; nothing is written to disk.
Requires: pip install cryptography, ffmpeg on PATH.
"""
import base64, hashlib, json, os, re, shutil, struct, subprocess, sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ITER = 600_000
src_html, src_bin, outdir, passwd = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]

html = open(src_html, encoding="utf-8").read()
m = re.search(r'PAYLOAD = (\{.*?\});', html, re.S)
payload = json.loads(m.group(1))


def kdf(salt, iters=ITER):
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt,
                      iterations=iters).derive(passwd.encode())


def strip_jpeg_metadata(data: bytes) -> bytes:
    """Drop COM / APP1(Exif,XMP) / APP13(IPTC) / APP14 segments; keep JFIF+ICC."""
    out = bytearray(data[:2])
    i = 2
    while i < len(data) - 1:
        if data[i] != 0xFF:
            out += data[i:]
            break
        marker = data[i + 1]
        if marker == 0xDA:            # start of scan: copy the rest verbatim
            out += data[i:]
            break
        ln = struct.unpack(">H", data[i + 2:i + 4])[0]
        seg = data[i:i + 2 + ln]
        drop = marker in (0xFE, 0xE1, 0xED, 0xEE)
        if marker == 0xE2:            # APP2: keep ICC only
            drop = not seg[4:16].startswith(b"ICC_PROFILE")
        if not drop:
            out += seg
        i += 2 + ln
    return bytes(out)


# ---- 1. payload (text + photos live inside the encrypted JSON) -------------
data = json.loads(AESGCM(kdf(base64.b64decode(payload["salt"]), payload["iter"])).decrypt(
    base64.b64decode(payload["iv"]), base64.b64decode(payload["ct"]), None))

for ph in data.get("photos", []):
    if ph.get("d"):
        raw = strip_jpeg_metadata(base64.b64decode(ph["d"]))
        ph["d"] = base64.b64encode(raw).decode()

plain = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode()
salt = os.urandom(16)
iv = os.urandom(12)
key = kdf(salt)
ct = AESGCM(key).encrypt(iv, plain, None)

# ---- 2. song: strip tags/cover art losslessly, then re-encrypt -------------
os.makedirs(outdir, exist_ok=True)
tmp_song = os.path.join(outdir, ".song-src.m4a")
open(tmp_song, "wb").write(AESGCM(kdf(base64.b64decode(payload["salt"]), payload["iter"])).decrypt(
    base64.b64decode(payload["song"]["iv"]), open(src_bin, "rb").read(), None))
clean = os.path.join(outdir, ".song-clean.m4a")
subprocess.run(["ffmpeg", "-y", "-v", "error", "-i", tmp_song, "-map", "0:a",
                "-c", "copy", "-map_metadata", "-1", "-map_chapters", "-1",
                "-fflags", "+bitexact", "-flags:a", "+bitexact", clean], check=True)
song_iv = os.urandom(12)
song_ct = AESGCM(key).encrypt(song_iv, open(clean, "rb").read(), None)
song_name = "media-" + hashlib.sha256(song_ct).hexdigest()[:10] + ".bin"
open(os.path.join(outdir, song_name), "wb").write(song_ct)
for f in (tmp_song, clean):
    os.remove(f)

new_payload = {"v": 2, "iter": ITER,
               "salt": base64.b64encode(salt).decode(),
               "iv": base64.b64encode(iv).decode(),
               "ct": base64.b64encode(ct).decode(),
               "song": {"name": song_name,
                        "iv": base64.b64encode(song_iv).decode(),
                        "mime": "audio/mp4"}}

html = html[:m.start(1)] + json.dumps(new_payload, separators=(",", ":")) + ";" + html[m.end():]

# ---- 3. CSP meta (idempotent: replace any existing one) --------------------
html = re.sub(r'<meta http-equiv="Content-Security-Policy"[^>]*>\n?', "", html)
csp = ("default-src 'none'; script-src 'sha256-PLACEHOLDER'; style-src 'unsafe-inline'; "
       "img-src 'self' data: blob:; media-src 'self' blob:; font-src data:; "
       "connect-src 'self'; form-action 'none'; base-uri 'none'; object-src 'none'; "
       "frame-ancestors 'none'")
anchor = '<meta name="referrer" content="no-referrer">'
assert anchor in html, "referrer meta not found"
html = html.replace(anchor, anchor + '\n<meta http-equiv="Content-Security-Policy" content="%s">' % csp, 1)

html = html.replace('content="noindex, nofollow, noarchive, nosnippet"',
                    'content="noindex, nofollow, noarchive, nosnippet, noimageindex"', 1)
if 'rel="icon"' not in html:
    html = html.replace('<title>', '<link rel="icon" href="data:,">\n<title>', 1)

# ---- 4. progressive delay on wrong passcode (idempotent) ------------------
old_err = 'function showErr() { err.hidden = false; busy.hidden = true; btn.disabled = false; input.select(); }'
new_err = ('var fails = 0;\n'
           '  function showErr() {\n'
           '    fails++;\n'
           '    err.hidden = false; busy.hidden = true; btn.disabled = true; input.disabled = true;\n'
           '    var wait = Math.min(6000, 600 + fails * 600);\n'
           '    setTimeout(function () { input.disabled = false; btn.disabled = false; input.select(); }, wait);\n'
           '  }')
if old_err in html:
    html = html.replace(old_err, new_err, 1)

# ---- 5. hash the final inline script and drop it into the CSP -------------
sm = re.search(r"<script>(.*)</script>", html, re.S)
script_hash = base64.b64encode(hashlib.sha256(sm.group(1).encode()).digest()).decode()
html = html.replace("'sha256-PLACEHOLDER'", "'sha256-%s'" % script_hash, 1)

open(os.path.join(outdir, "index.html"), "w", encoding="utf-8").write(html)
print("iter", ITER, "| payload ct", len(ct), "bytes | song", len(song_ct), "bytes ->", song_name)
print("script hash sha256-%s" % script_hash)
