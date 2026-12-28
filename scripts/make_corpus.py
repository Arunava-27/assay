"""Builds the format test corpus in tests/corpus. Needs Python 3.8+ and Pillow. Deterministic.

Files that no standard library writes (Mach-O, DEX, PCAP, disk images and so on) are assembled field by field from
their specifications, with real checksums, so the parsers are tested against the layout the formats define."""
import gzip, hashlib, io, os, py_compile, struct, tarfile, tempfile, zipfile, zlib
from pathlib import Path
from PIL import Image

OUT = Path(__file__).parents[1] / "tests" / "corpus"
FIXED = (2026, 11, 1, 12, 0, 0)  # zip entry times, so archives are byte-identical on every run
files: dict[str, bytes] = {}


def picture(w, h):
    return Image.frombytes("RGB", (w, h), bytes(((x * 7) ^ (y * 3)) & 255 for y in range(h) for x in range(w) for _ in range(3)))


def save(img, fmt, **kw):
    b = io.BytesIO(); img.save(b, fmt, **kw); return b.getvalue()


def zip_of(entries, method=zipfile.ZIP_DEFLATED):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", method) as z:
        for name, data in entries: z.writestr(zipfile.ZipInfo(name, FIXED), data, compress_type=method)
    return b.getvalue()


def crc(b): return zlib.crc32(b) & 0xFFFFFFFF


# Images
files["image.gif"] = save(picture(40, 30), "GIF", save_all=True, append_images=[picture(40, 30).rotate(90)], duration=100)
files["image.tif"] = save(picture(48, 32), "TIFF")
files["image.webp"] = save(picture(64, 48), "WEBP", lossless=True)
files["photo.jpg"] = save(picture(64, 48), "JPEG", quality=80)

# Audio and video
def mp3():
    tag_body = b"TIT2" + struct.pack(">I", 11) + b"\0\0" + b"\x03Field tone"
    size = len(tag_body)
    syncsafe = bytes([(size >> 21) & 127, (size >> 14) & 127, (size >> 7) & 127, size & 127])
    frame = b"\xFF\xFB\x90\x64" + bytes(417 - 4)  # MPEG-1 layer III, 128 kbit/s, 44.1 kHz, no padding: 417 bytes
    return b"ID3\x03\x00\x00" + syncsafe + tag_body + frame * 20
files["tone.mp3"] = mp3()

def flac():
    rate, channels, bits, samples = 44100, 2, 16, 441000
    info = struct.pack(">HH", 4096, 4096) + (0).to_bytes(3, "big") + (0).to_bytes(3, "big")
    packed = (rate << 44) | ((channels - 1) << 41) | ((bits - 1) << 36) | samples
    info += packed.to_bytes(8, "big") + hashlib.md5(b"").digest()
    vendor, comment = b"assay corpus", b"TITLE=Field tone"
    vorbis = struct.pack("<I", len(vendor)) + vendor + struct.pack("<I", 1) + struct.pack("<I", len(comment)) + comment
    return b"fLaC" + bytes([0]) + len(info).to_bytes(3, "big") + info + bytes([0x84]) + len(vorbis).to_bytes(3, "big") + vorbis + b"\xFF\xF8\x69\x08" + bytes(60)
files["tone.flac"] = flac()

def box(kind, body): return struct.pack(">I", 8 + len(body)) + kind + body
def mp4():
    mvhd = box(b"mvhd", bytes(4) + struct.pack(">IIII", 0, 0, 1000, 12500) + bytes(80))  # timescale 1000, duration 12.5 s
    return box(b"ftyp", b"isom" + struct.pack(">I", 512) + b"isomiso2mp41") + box(b"moov", mvhd) + box(b"mdat", bytes(range(256)) * 4)
files["clip.mp4"] = mp4()

def ebml(id_bytes, body):  # sizes are written as 8-byte variable-length integers: a leading 0x01, then the length
    return id_bytes + (0x01000000_00000000 | len(body)).to_bytes(8, "big") + body
def mkv():
    head = ebml(b"\x42\x86", b"\x01") + ebml(b"\x42\x82", b"matroska") + ebml(b"\x42\x87", b"\x04")
    return ebml(b"\x1A\x45\xDF\xA3", head) + ebml(b"\x18\x53\x80\x67", ebml(b"\x15\x49\xA9\x66", ebml(b"\x2A\xD7\xB1", b"\x0F\x42\x40")))
files["clip.mkv"] = mkv()

# Documents
def pdf(update=False):
    secret = zlib.compress(b"BT /F1 12 Tf 72 712 Td (flag{nested_pdf_stream}) Tj ET")
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>",
            b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(secret) + secret + b"\nendstream"]
    out, offsets = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"), []
    for i, o in enumerate(objs, 1):
        offsets.append(len(out)); out += b"%d 0 obj\n" % i + o + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1) + b"".join(b"%010d 00000 n \n" % x for x in offsets)
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref)
    if update:  # an incremental update that adds a script run on opening
        at = len(out); out += b"5 0 obj\n<< /Type /Action /S /JavaScript /JS (app.alert('hello')) >>\nendobj\n"
        cat = len(out); out += b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /OpenAction 5 0 R >>\nendobj\n"
        x2 = len(out); out += b"xref\n0 1\n0000000000 65535 f \n1 1\n%010d 00000 n \n5 1\n%010d 00000 n \n" % (cat, at)
        out += b"trailer\n<< /Size 6 /Root 1 0 R /Prev %d >>\nstartxref\n%d\n%%%%EOF\n" % (xref, x2)
    return bytes(out)
files["doc.pdf"], files["doc-updated.pdf"] = pdf(), pdf(True)

ct = b'<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>'
files["report.docx"] = zip_of([("[Content_Types].xml", ct), ("word/document.xml", b"<w:document>Field report</w:document>")])
files["macro.docm"] = zip_of([("[Content_Types].xml", ct), ("word/document.xml", b"<w:document/>"), ("word/vbaProject.bin", b"\xd0\xcf\x11\xe0" + bytes(60))])
files["ledger.xlsx"] = zip_of([("[Content_Types].xml", ct), ("xl/workbook.xml", b"<workbook/>")])

# Programs
def dex():
    data = b"\x05Hello\0\x10Ljava/lang/Object;\0"
    head = bytearray(0x70); head[0:8] = b"dex\n035\0"
    struct.pack_into("<IIIIIIII", head, 32, 0x70 + len(data), 0x70, 0x12345678, 0, 0, 0, 2, 0x70)  # size, header, endian, link, link off, map, strings, string off
    struct.pack_into("<II", head, 0x40, 1, 0x70); struct.pack_into("<II", head, 0x58, 3, 0x70); struct.pack_into("<II", head, 0x60, 1, 0x70)
    struct.pack_into("<II", head, 0x68, len(data), 0x70)
    body = bytes(head) + data
    sig = hashlib.sha1(body[32:]).digest(); body = body[:12] + sig + body[32:]
    adler = zlib.adler32(body[12:]) & 0xFFFFFFFF
    return body[:8] + struct.pack("<I", adler) + body[12:]
files["classes.dex"] = dex()
files["app.apk"] = zip_of([("AndroidManifest.xml", b"\x03\x00\x08\x00" + bytes(60)), ("classes.dex", files["classes.dex"]), ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n")])
files["tool.jar"] = zip_of([("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\nMain-Class: Hello\n"), ("Hello.class", b"")])

def java_class():
    def utf8(s): return b"\x01" + struct.pack(">H", len(s)) + s
    pool = [b"\x07\x00\x02", utf8(b"Hello"), b"\x07\x00\x04", utf8(b"java/lang/Object")]
    return b"\xCA\xFE\xBA\xBE" + struct.pack(">HHH", 0, 52, len(pool) + 1) + b"".join(pool) + struct.pack(">HHHHHHH", 0x21, 1, 3, 0, 0, 0, 0)
files["Hello.class"] = java_class()

with tempfile.TemporaryDirectory() as d:
    src = Path(d, "hello.py"); src.write_bytes(b"print('kestrel')\n"); os.utime(src, (1_700_000_000, 1_700_000_000))
    files["hello.pyc"] = Path(py_compile.compile(str(src), cfile=str(Path(d, "hello.pyc")), dfile="hello.py", invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP)).read_bytes()

def macho():
    code = b"\x55\x48\x89\xe5\x31\xc0\x5d\xc3" * 8
    text_off, base = 0x1000, 0x100000000
    sect = b"__text".ljust(16, b"\0") + b"__TEXT".ljust(16, b"\0") + struct.pack("<QQIIIIIIII", base + text_off, len(code), text_off, 4, 0, 0, 0x80000400, 0, 0, 0)
    seg = struct.pack("<II", 0x19, 72 + 80) + b"__TEXT".ljust(16, b"\0") + struct.pack("<QQQQiiII", base, 0x2000, 0, text_off + len(code), 5, 5, 1, 0) + sect
    main = struct.pack("<IIQQ", 0x80000028, 24, text_off, 0)
    head = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 2, len(seg) + len(main), 0x85, 0)
    out = bytearray(head + seg + main); out += bytes(text_off - len(out)); out += code
    return bytes(out)
files["tiny.macho"] = macho()
def fat():
    thin = files["tiny.macho"]
    return struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">iiIII", 0x01000007, 3, 0x1000, len(thin), 12) + bytes(0x1000 - 28) + thin
files["fat.macho"] = fat()

def pe(overlay=b""):
    raw, size, b = 0x400, 0x200, bytearray(0x600)
    b[0:2] = b"MZ"; struct.pack_into("<I", b, 60, 0x80); b[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", b, 0x84, 0x8664, 1, 1_700_000_000, 0, 0, 240, 0x22)
    struct.pack_into("<H", b, 0x98, 0x20B); struct.pack_into("<Q", b, 0x98 + 24, 0x140000000)
    s = 0x98 + 240; b[s:s + 8] = b".text\0\0\0"; struct.pack_into("<IIII", b, s + 8, size, 0x1000, size, raw); struct.pack_into("<I", b, s + 36, 0x60000020)
    b[raw:raw + size] = b"\x90" * size
    return bytes(b) + overlay
files["tiny.exe"] = pe()
files["overlay.exe"] = pe(b"OVERLAY!" + bytes(range(256)) * 8)

# Archives
def tar_of():
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w", format=tarfile.USTAR_FORMAT) as t:
        for name, data in [("notes.txt", b"kestrel field notes\n" * 40), ("image.gif", files["image.gif"]), ("inner.txt.gz", gzip.compress(b"flag{tar_then_gzip}\n" * 10, mtime=0))]:
            info = tarfile.TarInfo(name); info.size = len(data); info.mtime = 1_700_000_000; t.addfile(info, io.BytesIO(data))
    return b.getvalue()
files["bundle.tar"] = tar_of()
files["nested.zip"] = zip_of([("bundle.tar", files["bundle.tar"]), ("readme.txt", b"open bundle.tar\n")])

def seven_zip():
    nxt = b"\x01\x04\x06\x00" + bytes(12)
    start = struct.pack("<QQI", 64, len(nxt), crc(nxt))
    return b"7z\xBC\xAF\x27\x1C\x00\x04" + struct.pack("<I", crc(start)) + start + bytes(64) + nxt
files["archive.7z"] = seven_zip()

def vint(n):
    out = bytearray()
    while True:
        out.append((n & 0x7F) | (0x80 if n > 0x7F else 0)); n >>= 7
        if not n: return bytes(out)
def rar5():
    def block(kind):
        body = vint(kind) + vint(0) + (vint(0) if kind == 1 else vint(0))
        data = vint(len(body)) + body
        return struct.pack("<I", crc(data)) + data
    return b"Rar!\x1A\x07\x01\x00" + block(1) + block(5)
files["archive.rar"] = rar5()

def cpio():
    out = bytearray()
    for i, (name, data) in enumerate([(b"init", b"#!/bin/sh\necho kestrel\n"), (b"etc/hostname", b"kestrel\n"), (b"TRAILER!!!", b"")]):
        head = b"070701" + b"".join(b"%08X" % v for v in [i + 1, 0o100644, 0, 0, 1, 1_700_000_000, len(data), 0, 0, 0, 0, len(name) + 1, 0])
        out += head + name + b"\0"; out += bytes(-len(out) % 4); out += data; out += bytes(-len(out) % 4)
    return bytes(out)
files["rootfs.cpio"] = cpio()

def uimage():
    data = gzip.compress(b"kestrel kernel image " * 200, mtime=0)
    head = bytearray(struct.pack(">IIIIIIIBBBB32s", 0x27051956, 0, 1_700_000_000, len(data), 0x80008000, 0x80008000, crc(data), 5, 2, 2, 1, b"kestrel-kernel"))
    struct.pack_into(">I", head, 4, crc(bytes(head)))
    return bytes(head) + data
files["firmware.uimage"] = uimage()

def squashfs():
    size = 4096
    sb = struct.pack("<IIIIIHHHHHHQQ", 0x73717368, 3, 1_700_000_000, 131072, 1, 1, 17, 0, 1, 4, 0, 0x60, size)
    return sb + bytes(size - len(sb))
files["image.squashfs"] = squashfs()

# Captures
def udp_packet(i):
    payload = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07kestrel\x07example\x03net\x00\x00\x01\x00\x01"
    udp = struct.pack(">HHHH", 50000 + i, 53, 8 + len(payload), 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), i, 0, 64, 17, 0, bytes([10, 0, 0, 7]), bytes([10, 0, 0, 1])) + udp
    return b"\x02" * 6 + b"\x04" * 6 + b"\x08\x00" + ip
def pcap():
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i in range(5): p = udp_packet(i); out += struct.pack("<IIII", 1_700_000_000 + i, 250_000, len(p), len(p)) + p
    return out
files["capture.pcap"] = pcap()
def pcapng():
    def blk(kind, body):
        body += bytes(-len(body) % 4); n = 12 + len(body)
        return struct.pack("<II", kind, n) + body + struct.pack("<I", n)
    out = blk(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)) + blk(1, struct.pack("<HHI", 1, 0, 65535))
    for i in range(3):
        p = udp_packet(i); t = (1_700_000_000 + i) * 1_000_000
        out += blk(6, struct.pack("<IIIII", 0, t >> 32, t & 0xFFFFFFFF, len(p), len(p)) + p)
    return out
files["capture.pcapng"] = pcapng()

# Disks
def fat12(sectors=128, label=b"ASSAYDISK  "):
    bs = bytearray(512); bs[0:3] = b"\xEB\x3C\x90"; bs[3:11] = b"ASSAY1.0"
    struct.pack_into("<HBHBHHBHHHII", bs, 11, 512, 1, 1, 2, 224, sectors, 0xF8, 1, 32, 2, 0, 0)
    bs[36] = 0x80; bs[38] = 0x29; struct.pack_into("<I", bs, 39, 0x1234ABCD); bs[43:54] = label; bs[54:62] = b"FAT12   "
    bs[510:512] = b"\x55\xAA"
    return bytes(bs) + bytes((sectors - 1) * 512)
def mbr_disk():
    vol = fat12(); mbr = bytearray(512)
    struct.pack_into("<B3sB3sII", mbr, 446, 0x80, b"\0\0\0", 0x01, b"\0\0\0", 1, len(vol) // 512)
    mbr[510:512] = b"\x55\xAA"
    return bytes(mbr) + vol
files["disk.img"] = mbr_disk()

def ext2(blocks=64):
    sb = bytearray(1024)
    struct.pack_into("<IIIIIIIIIIII", sb, 0, 16, blocks, 0, 40, 5, 1, 0, 0, 8192, 8192, 16, 0)
    struct.pack_into("<HHHH", sb, 52, 0, 0xFFFF, 0xEF53, 1); struct.pack_into("<I", sb, 76, 1); sb[120:136] = b"assay-data".ljust(16, b"\0")
    return bytes(1024) + bytes(sb) + bytes(blocks * 1024 - 2048)
def gpt_disk():
    part = ext2(); first = 34; last = first + len(part) // 512 - 1; total = last + 34
    entry = bytes.fromhex("af3dc60f838472478e793d69d8477de4") + bytes(range(16)) + struct.pack("<QQQ", first, last, 0) + "assay-data".encode("utf-16-le").ljust(72, b"\0")
    entries = entry + bytes(128 * 127)
    head = bytearray(struct.pack("<8sIIIIQQQQ16sQIII", b"EFI PART", 0x10000, 92, 0, 0, 1, total - 1, first, last, bytes(range(32, 48)), 2, 128, 128, crc(entries)))
    struct.pack_into("<I", head, 16, crc(bytes(head)))
    mbr = bytearray(512); struct.pack_into("<B3sB3sII", mbr, 446, 0, b"\0\0\0", 0xEE, b"\0\0\0", 1, total - 1); mbr[510:512] = b"\x55\xAA"
    disk = bytes(mbr) + bytes(head) + bytes(512 - len(head)) + entries + part
    return disk + bytes(total * 512 - len(disk))
files["gpt.img"] = gpt_disk()

# CTF: a message in the lowest bit of each colour value (red, green, blue, left to right, top to bottom, most significant bit first),
# EXIF with GPS, and a PNG text chunk
def lsb_pixels():
    px = bytearray(picture(64, 48).tobytes()); msg = b"flag{lsb_in_the_low_bits}\0"
    for i, bit in enumerate((c >> (7 - k)) & 1 for c in msg for k in range(8)): px[i] = (px[i] & 0xFE) | bit
    return Image.frombytes("RGB", (64, 48), bytes(px))
files["lsb.png"], files["lsb.bmp"] = save(lsb_pixels(), "PNG"), save(lsb_pixels(), "BMP")
def exif_jpg():
    from PIL import ExifTags
    exif = Image.Exif(); exif[0x010F] = "Kestrel Optics"; exif[0x0110] = "KO-7"; exif[0x0131] = "assay corpus"; exif[0x0132] = "2026:11:01 12:00:00"
    exif[ExifTags.IFD.GPSInfo] = {1: "N", 2: (51.0, 30.0, 0.0), 3: "W", 4: (0.0, 7.0, 39.0)}
    return save(picture(64, 48), "JPEG", quality=80, exif=exif.tobytes())
files["exif.jpg"] = exif_jpg()
def text_png():
    from PIL.PngImagePlugin import PngInfo
    info = PngInfo(); info.add_text("Comment", "flag{text_chunk}"); info.add_text("Author", "assay corpus", zip=True)
    return save(picture(32, 32), "PNG", pnginfo=info)
files["comment.png"] = text_png()

# Malware-analysis specimens. Neither does anything: the code returns at once and no import is ever called. They carry the
# structures static analysis looks for, at offsets the tests know.
def build_pe(sections, entry, imports=(), exports=(), tls=None, rsrc=None, cert=b"", base=0x140000000):
    """sections: [(name, rva, data, flags)] with data placed at 0x200-aligned file offsets. The .rdata section, if present,
    is filled with the import, export and TLS tables and its own data is appended after them."""
    ALIGN, hdr = 0x200, 0x400
    def at(rva, layout):
        for name, r, off, size in layout:
            if r <= rva < r + max(size, 1): return off + rva - r
        raise ValueError(hex(rva))
    rd = next((x for x in sections if x[0] == ".rdata"), None)
    dirs, rdata = {}, bytearray()
    if rd:
        r0 = rd[1]
        def put(blob):
            pos = len(rdata); rdata.extend(blob); rdata.extend(bytes(-len(rdata) % 8)); return r0 + pos
        if imports:  # descriptors, then for each DLL its lookup and address tables, names and hint/name entries
            desc_at = len(rdata); rdata.extend(bytes(20 * (len(imports) + 1)))
            descs = []
            for dll, names in imports:
                hn = [put(struct.pack("<H", 0) + n.encode() + b"\0") for n in names]
                ilt = put(b"".join(struct.pack("<Q", x) for x in hn) + bytes(8)); iat = put(b"".join(struct.pack("<Q", x) for x in hn) + bytes(8))
                descs.append(struct.pack("<IIIII", ilt, 0, 0, put(dll.encode() + b"\0"), iat))
            rdata[desc_at:desc_at + 20 * len(descs)] = b"".join(descs); dirs[1] = (r0 + desc_at, 20 * (len(imports) + 1))
        if exports:
            name = put(b"suspicious.exe\0"); names = [put(n.encode() + b"\0") for n in exports]
            funcs = put(b"".join(struct.pack("<I", 0x1000 + 16 * i) for i in range(len(exports)))); nptr = put(b"".join(struct.pack("<I", x) for x in names)); ords = put(b"".join(struct.pack("<H", i) for i in range(len(exports))))
            dirs[0] = (put(struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, name, 1, len(exports), len(exports), funcs, nptr, ords)), 40)
        if tls is not None:
            cb = put(struct.pack("<QQ", base + tls, 0)); idx = put(bytes(8))
            dirs[9] = (put(struct.pack("<QQQQII", 0, 0, base + idx, base + cb, 0, 0)), 40)
        rdata.extend(rd[2]); sections = [x if x[0] != ".rdata" else (x[0], x[1], bytes(rdata), x[3]) for x in sections]
    if rsrc is not None:  # root -> type 10 (RCDATA) -> id 101 -> language 1033 -> data
        rr = next(x for x in sections if x[0] == ".rsrc")[1]
        tree = struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + struct.pack("<II", 10, 0x80000018)
        tree += struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + struct.pack("<II", 101, 0x80000030)
        tree += struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + struct.pack("<II", 1033, 0x48)
        tree += struct.pack("<IIII", rr + 0x60, len(rsrc), 0, 0) + bytes(8) + rsrc  # the data entry, eight bytes of padding, then the data
        sections = [x if x[0] != ".rsrc" else (x[0], x[1], tree, x[3]) for x in sections]; dirs[2] = (rr, len(tree))
    layout, off = [], hdr
    for name, rva, data, flags in sections:
        size = len(data) + (-len(data) % ALIGN); layout.append((name, rva, off if data else 0, size)); off += size
    out = bytearray(off)
    out[0:2] = b"MZ"; struct.pack_into("<I", out, 60, 0x80); out[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", out, 0x84, 0x8664, len(sections), 1_700_000_000, 0, 0, 240, 0x22)
    o = 0x98; struct.pack_into("<HBBIIIII", out, o, 0x20B, 14, 0, 0x200, 0, 0, entry, 0x1000); struct.pack_into("<QII", out, o + 24, base, 0x1000, ALIGN)
    struct.pack_into("<HHHHHHIIII", out, o + 40, 6, 0, 0, 0, 6, 0, 0, max(r for _, r, _, _ in layout) + 0x2000, hdr, 0); struct.pack_into("<HH", out, o + 68, 2, 0x8160)
    struct.pack_into("<I", out, o + 108, 16)
    if cert: dirs[4] = (len(out), len(cert))
    for i, (r, n) in dirs.items(): struct.pack_into("<II", out, o + 112 + i * 8, r, n)
    for i, ((name, rva, data, flags), (_, _, foff, size)) in enumerate(zip(sections, layout)):
        h = o + 240 + i * 40; out[h:h + 8] = name.encode().ljust(8, b"\0")
        vsize = 0x10000 if not data else len(data)
        struct.pack_into("<IIIIIIHHI", out, h + 8, vsize, rva, size if data else 0, foff, 0, 0, 0, 0, flags)
        if data: out[foff:foff + len(data)] = data
    return bytes(out) + cert
CODE = bytes.fromhex("554889e54883ec2031c04883c4205dc3") + b"\xc3" + b"\xcc" * 15  # push rbp; mov rbp, rsp; sub rsp, 32; xor eax, eax; add rsp, 32; pop rbp; ret / TLS: ret
NOTES = (b"http://update.kestrel-relay.example/payload.bin\0Software\\Microsoft\\Windows\\CurrentVersion\\Run\0C:\\Users\\Public\\svchost.exe\0"
         b"10.13.37.7\0ops@kestrel-relay.example\0Mozilla/5.0 (Windows NT 10.0; Win64; x64)\0" + "HKEY_CURRENT_USER\\Software\\Kestrel\0".encode("utf-16-le"))
cert = struct.pack("<IHH", 64, 0x200, 2) + bytes(56)
files["suspicious.exe"] = build_pe([(".text", 0x1000, CODE, 0x60000020), (".rdata", 0x2000, NOTES, 0x40000040), (".rsrc", 0x4000, b"", 0x40000040)], 0x1000,
    imports=[("KERNEL32.dll", ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "IsDebuggerPresent", "LoadLibraryA", "GetProcAddress"]), ("ADVAPI32.dll", ["RegOpenKeyExA", "RegSetValueExA"]),
             ("urlmon.dll", ["URLDownloadToFileA"]), ("USER32.dll", ["SetWindowsHookExA", "GetAsyncKeyState"])],
    exports=["InstallHook", "RemoveHook"], tls=0x1010, rsrc=gzip.compress(b"dropped payload: kestrel relay config\n" * 20, mtime=0), cert=cert)
noise = bytes((i * 2654435761 >> 13) & 255 for i in range(0x1800))
files["packed.exe"] = build_pe([("UPX0", 0x1000, b"", 0xE0000080), ("UPX1", 0x11000, noise, 0xE0000040), (".rdata", 0x13000, b"", 0x40000040)], 0x11800,
    imports=[("KERNEL32.DLL", ["LoadLibraryA", "GetProcAddress", "VirtualProtect", "ExitProcess"])])

# A behaviour report in the shape CAPE writes, for the sandbox viewer. Made up: no sample was run.
import json
files["sandbox-report.json"] = json.dumps({
    "info": {"id": 42, "started": "2026-11-01 12:00:00", "ended": "2026-11-01 12:02:00", "machine": {"name": "win10-analysis"}},
    "target": {"file": {"name": "suspicious.exe", "sha256": hashlib.sha256(files["suspicious.exe"]).hexdigest()}},
    "behavior": {
        "processes": [
            {"process_id": 1200, "process_name": "suspicious.exe", "parent_id": 900, "first_seen": "2026-11-01 12:00:01,100", "module_path": "C:\\Users\\Public\\suspicious.exe"},
            {"process_id": 1300, "process_name": "cmd.exe", "parent_id": 1200, "first_seen": "2026-11-01 12:00:03,250", "module_path": "C:\\Windows\\System32\\cmd.exe"},
            {"process_id": 1310, "process_name": "whoami.exe", "parent_id": 1300, "first_seen": "2026-11-01 12:00:03,900", "module_path": "C:\\Windows\\System32\\whoami.exe"}],
        "summary": {"write_files": ["C:\\Users\\Public\\svchost.exe"], "delete_files": ["C:\\Users\\Public\\suspicious.exe"],
                    "write_keys": ["HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\updater"], "executed_commands": ["cmd.exe /c whoami"], "mutexes": ["Global\\kestrel-relay"]}},
    "network": {"dns": [{"request": "update.kestrel-relay.example", "type": "A", "answers": [{"data": "10.13.37.7", "type": "A"}]}],
                "http": [{"method": "GET", "host": "update.kestrel-relay.example", "uri": "/payload.bin", "port": 80}],
                "tcp": [{"src": "192.168.56.10", "sport": 49712, "dst": "10.13.37.7", "dport": 80, "time": 2.4}]},
    "signatures": [{"name": "persistence_autorun", "description": "Installs itself for autorun at Windows startup", "severity": 3, "ttp": [{"ttp": "T1547.001"}]},
                   {"name": "network_http", "description": "Makes HTTP requests", "severity": 2, "ttp": []}],
}, indent=1).encode()

# Damaged, nested, appended and polyglot
files["cut.gif"] = files["image.gif"][:len(files["image.gif"]) // 2]
files["cut.pcap"] = files["capture.pcap"][:-40]
bad = bytearray(files["capture.pcapng"]); bad[-4] ^= 0xFF; files["bad.pcapng"] = bytes(bad)
bad = bytearray(files["gpt.img"]); bad[512 + 40] ^= 1; files["bad-crc.img"] = bytes(bad)
files["appended.png"] = save(picture(16, 16), "PNG") + b"SECRET:" + bytes(range(200))
files["gifar.gif"] = files["image.gif"] + zip_of([("payload.txt", b"flag{gif_and_zip}\n" * 4)])
def jpeg_pdf():
    jpg = files["photo.jpg"]; doc = b"%PDF-1.4\n" + files["doc.pdf"][9:]
    com = b"\xFF\xFE" + struct.pack(">H", len(doc) + 2) + doc
    return jpg[:2] + com + jpg[2:]
files["polyglot.jpg"] = jpeg_pdf()

OUT.mkdir(parents=True, exist_ok=True)
for name, data in files.items():
    (OUT / name).write_bytes(data)
print(f"{len(files)} files in {OUT}")
