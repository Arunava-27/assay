"""Builds the sample files. Needs numpy, Pillow and Go. Deterministic, except for the Go toolchain version."""
import base64, gzip, io, json, os, random, sqlite3, struct, subprocess, sys, tempfile, wave, zlib
from pathlib import Path
import numpy as np
from PIL import Image, ImageDraw

HERE, OUT = Path(__file__).parent, Path(__file__).parents[1] / "public" / "specimens"
rnd, rng = random.Random(7), np.random.default_rng(7)


def noise(h, w, cells, seed):
    g = np.random.default_rng(seed).random((cells + 2, cells + 2))
    y, x = np.mgrid[0:h, 0:w]
    fy, fx = y / h * cells, x / w * cells
    iy, ix = fy.astype(int), fx.astype(int)
    ty, tx = fy - iy, fx - ix
    ty, tx = ty * ty * (3 - 2 * ty), tx * tx * (3 - 2 * tx)
    a = g[iy, ix] * (1 - tx) + g[iy, ix + 1] * tx
    b = g[iy + 1, ix] * (1 - tx) + g[iy + 1, ix + 1] * tx
    return a * (1 - ty) + b * ty


def agate(h, w, seed=3, bands=15.0):
    y, x = np.mgrid[0:h, 0:w]
    r = np.hypot((x - w * .56) / w, (y - h * .47) / h * .8)
    f = r * 1.5 + .34 * noise(h, w, 5, seed) + .13 * noise(h, w, 13, seed + 1) + .035 * noise(h, w, 44, seed + 2)
    t = .5 + .5 * np.sin(f * bands * 2.6) * np.cos(f * bands * .7 + 1)
    stops = np.array([[24, 14, 38], [92, 28, 64], [196, 74, 62], [240, 168, 92], [250, 232, 204], [120, 178, 176], [34, 66, 94]], float)
    p = np.clip(t, 0, .9999) * (len(stops) - 1)
    i, u = p.astype(int), (p % 1)[..., None]
    img = stops[i] * (1 - u) + stops[i + 1] * u
    img *= (.78 + .3 * noise(h, w, 90, seed + 3))[..., None]
    return np.clip(img, 0, 255).astype(np.uint8)


def bell(seconds, rate, notes):
    t = np.arange(int(seconds * rate)) / rate
    out = np.zeros_like(t)
    for start, f, amp in notes:
        u = np.clip(t - start, 0, None)
        env = np.exp(-u * 1.5) * (u > 0)
        for k, a in ((1, 1), (2.01, .5), (2.99, .28), (4.17, .16)):
            out += amp * a * env * np.sin(2 * np.pi * f * k * u + 1.7 * np.sin(2 * np.pi * f * .5 * u) * np.exp(-u * 3))
    return out / np.abs(out).max()


def log(lines):
    hosts = ["edge-1", "edge-2", "relay", "vault", "north"]
    acts = ["accepted key for", "closed session of", "rotated token for", "refused login from", "synced ledger with"]
    who = ["mara", "ilya", "tomas", "wren", "odile", "cass"]
    return "".join(f"2026-11-{1 + i // 220:02d} {i // 9 % 24:02d}:{i * 7 % 60:02d}:{i * 13 % 60:02d} {rnd.choice(hosts)} "
                   f"{rnd.choice(acts)} {rnd.choice(who)} port={rnd.randint(1024, 65535)} ms={rnd.randint(1, 900)}\n" for i in range(lines))


def xor(data, key):
    k = np.frombuffer((key * (len(data) // len(key) + 1))[:len(data)], np.uint8)
    return (np.frombuffer(data, np.uint8) ^ k).tobytes()


def firmware(elf):
    text = elf[0x1000:]
    img = bytearray()

    def put(at, blob):
        assert len(img) <= at, (hex(len(img)), hex(at))
        img.extend(b"\xff" * (at - len(img)))
        img.extend(blob)

    put(0, b"\0" * 64)
    put(0x40, text[:0x1C000])
    buf = io.BytesIO()
    with gzip.GzipFile("rootfs.bin", "wb", 9, buf, mtime=0) as g:
        g.write(text[0x40000:0x40000 + 760_000])
    put(0x20000, buf.getvalue())
    at = (len(img) + 0x1FFF) & ~0xFFF
    cfg = "# kestrel field unit, factory settings\n" + "".join(
        f"[channel.{i}]\nname = \"ch{i:02d}\"\nfrequency_khz = {433000 + i * 25}\npower_dbm = {rnd.randint(2, 14)}\nretries = {rnd.randint(1, 5)}\nenabled = {rnd.choice(['true', 'false'])}\n\n" for i in range(150))
    put(at, cfg.encode())
    at = (len(img) + 0x17FF) & ~0x7FF
    splash = Image.fromarray(agate(200, 320, 21, 11.0))
    d = ImageDraw.Draw(splash)
    d.ellipse((112, 52, 208, 148), fill=(12, 12, 20), outline=(250, 232, 204), width=3)
    d.polygon([(124, 104), (160, 74), (196, 92), (168, 98), (160, 130), (150, 104)], fill=(250, 232, 204))
    put(at, splash.tobytes())
    at = (len(img) + 0x17FF) & ~0x7FF
    table = b"".join(struct.pack("<HHIffHHQ", i, 0x5A5A, 1_700_000_000 + i * 30, 20 + 4 * np.sin(i / 40), 1013 + 2 * np.cos(i / 90), 3300 - i // 9, i % 7, 0) for i in range(2600))
    put(at, table)
    at = (len(img) + 0xFFF) & ~0x7FF
    pcm = (bell(11, 11025, [(0, 220, 1), (1.2, 330, .8), (2.4, 277, .9), (4, 440, .7), (5.6, 165, 1), (8, 220, .8)]) * 118 + 128).astype(np.uint8).tobytes()
    w = io.BytesIO()
    with wave.open(w, "wb") as f:
        f.setnchannels(1); f.setsampwidth(1); f.setframerate(11025); f.writeframes(pcm)
    put(at, w.getvalue())
    at = (len(img) + 0xFFF) & ~0x7FF
    ops = json.dumps({"unit": "kestrel", "beacon": {"interval_s": 900, "jitter": 0.2, "hosts": ["relay.example.net", "north.example.net"]},
                      "operators": [{"name": n, "id": rnd.randrange(10**8), "role": r, "zones": rnd.sample(range(40), 6)} for n, r in
                                    zip(["mara", "ilya", "tomas", "wren", "odile", "cass"] * 14, ["field", "relay", "audit"] * 28)]}, indent=1).encode()
    put(at, xor(ops, b"MAGPIE7!"))
    at = (len(img) + 0xBFF) & ~0x3FF
    cert = b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(rng.integers(0, 256, 9000, np.uint8).tobytes()) + b"-----END CERTIFICATE-----\n"
    put(at, cert)
    at = (len(img) + 0xBFF) & ~0x3FF
    p = io.BytesIO()
    Image.fromarray(agate(128, 128, 5, 8.0)).save(p, "PNG")
    put(at, p.getvalue())
    put((len(img) + 0x3FFF) & ~0xFFF, rng.integers(0, 256, 4096, np.uint8).tobytes())
    img[:64] = struct.pack("<4sHHIIII", b"KSTR", 2, 7, len(img), 0x40, 0x20000, zlib.crc32(bytes(img[64:]))) + b"kestrel-field-unit rev C\0".ljust(40, b"\0")
    return bytes(img)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(["go", "build", "-trimpath", "-ldflags=-s -w", "-o", f"{d}/courier", str(HERE / "courier.go")], check=True,
                       env={**os.environ, "GOOS": "linux", "GOARCH": "amd64", "CGO_ENABLED": "0"})
        elf = Path(d, "courier").read_bytes()
        db = sqlite3.connect(f"{d}/x.db")
        db.executescript("CREATE TABLE sightings(id INTEGER PRIMARY KEY, species TEXT, lat REAL, lon REAL, note TEXT); CREATE INDEX by_species ON sightings(species);")
        sp = ["kestrel", "magpie", "wren", "heron", "swift", "nightjar"]
        db.executemany("INSERT INTO sightings(species,lat,lon,note) VALUES(?,?,?,?)", [
            (rnd.choice(sp), 50 + rnd.random() * 8, rnd.random() * 9 - 6, rnd.choice(["at dusk", "pair, nesting", "single, in flight", "heard only", ""])) for _ in range(9000)])
        db.commit(); db.close()
        sqlite = Path(d, "x.db").read_bytes()
    files = {"kestrel-fw.bin": firmware(elf), "courier": elf, "sightings.db": sqlite, "sealed.bin": xor(log(2600).encode(), b"thin-section")}
    b = io.BytesIO(); Image.fromarray(agate(480, 720)).save(b, "BMP"); files["agate.bmp"] = b.getvalue()
    pcm = (bell(30, 22050, [(i * 1.45, f, 1) for i, f in enumerate([220, 330, 277, 440, 165, 247, 330, 185, 220, 294, 370, 440, 147, 220, 330, 277, 220, 165, 110, 220])]) * 122 + 128).astype(np.uint8).tobytes()
    w = io.BytesIO()
    with wave.open(w, "wb") as f:
        f.setnchannels(1); f.setsampwidth(1); f.setframerate(22050); f.writeframes(pcm)
    files["bells.wav"] = w.getvalue()
    for n, data in files.items():
        (OUT / n).write_bytes(data)
        print(f"{n:16} {len(data):>9,}", file=sys.stderr)


main()
