"""Build all synthetic forensic datasets for the dftoolkit test suite.

Everything is generated locally (no network, no third-party evidence):
  datasets/carve_image.raw        — raw image: contiguous + bi-fragmented
                                    JPEGs, PNG, decoys (manifest JSON)
  datasets/fs_fat32.img           — FAT32 volume with live + deleted files
  datasets/mft_records.bin        — bare NTFS $MFT stream incl. a
                                    timestomping case
  datasets/orphan_fragment.bin    — JPEG entropy-stream fragment (no header)
  datasets/ref.jpg                — reference JPEG (same "camera"/encoder)
  datasets/copymove_clean.jpg     — untampered image
  datasets/copymove_tampered.jpg  — copy-move forged image
  datasets/exif_clean.jpg         — JPEG with authentic-looking EXIF
                                    (camera + thumbnail)
  datasets/exif_stripped.jpg      — same image re-saved without EXIF
"""

import io
import json
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from PIL import Image, ImageDraw

DS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "datasets")
os.makedirs(DS, exist_ok=True)

CLUSTER = 512


# ------------------------------------------------------------------
# Synthetic image helpers
# ------------------------------------------------------------------

def make_image(w, h, seed, quality=88, fmt="JPEG"):
    rng = random.Random(seed)
    img = Image.new("RGB", (w, h))
    dr = ImageDraw.Draw(img)
    for x in range(w):
        r = int(255 * x / max(w - 1, 1))
        dr.line([(x, 0), (x, h)], fill=(r, 100 + seed % 50, 255 - r))
    for _ in range(50):
        x0, y0 = rng.randrange(w), rng.randrange(h)
        sw, sh = rng.randrange(8, max(9, w // 5)), rng.randrange(8, max(9, h // 5))
        color = (rng.randrange(256), rng.randrange(256), rng.randrange(256))
        if rng.random() < 0.5:
            dr.ellipse([x0, y0, x0 + sw, y0 + sh], fill=color)
        else:
            dr.rectangle([x0, y0, x0 + sw, y0 + sh], fill=color)
    buf = io.BytesIO()
    img.save(buf, fmt, quality=quality)
    return buf.getvalue(), img


# ------------------------------------------------------------------
# 1. Carving dataset (contiguous + fragmented JPEGs + decoys)
# ------------------------------------------------------------------

def pad_to_cluster(data, jpeg=True):
    """Pad to a whole number of clusters. For JPEGs the EOI marker (FF D9)
    is moved to the very last bytes of the last cluster (padding inserted
    before it); other file types are simply zero-padded."""
    n = -(-len(data) // CLUSTER)
    target = n * CLUSTER
    if len(data) < target and jpeg:
        data = data[:-2] + b"\x00" * (target - len(data)) + b"\xff\xd9"
    elif len(data) < target:
        data = data + b"\x00" * (target - len(data))
    return data, n


def build_carve_dataset():
    total = 200
    clusters = [bytes(CLUSTER) for _ in range(total)]
    manifest = {"cluster_size": CLUSTER, "total_clusters": total, "files": []}

    def alloc(n):
        run = 0
        for i, c in enumerate(clusters):
            run = run + 1 if c == bytes(CLUSTER) else 0
            if run >= n:
                return i - n + 1
        raise RuntimeError("no space")

    def write(start, data):
        for i in range(0, len(data), CLUSTER):
            # pad the tail so every cluster keeps its full 512 bytes
            chunk = data[i:i + CLUSTER].ljust(CLUSTER, b"\x00")
            clusters[start + i // CLUSTER] = chunk

    def place(name, ftype, data, is_jpeg=True):
        data, n = pad_to_cluster(data, jpeg=is_jpeg)
        start = alloc(n)
        write(start, data)
        manifest["files"].append({"name": name, "type": ftype,
                                  "size": len(data),
                                  "layout": [[start, start + n - 1]]})
        return start, n

    j1, _ = make_image(200, 150, 1)
    j2, _ = make_image(240, 160, 2)
    j3, _ = make_image(180, 140, 3)
    png = _make_png()
    place("photo_contiguous.jpg", "jpeg-contiguous", j1)
    place("picture_contiguous.jpg", "jpeg-contiguous", j2)
    place("logo.png", "png", png, is_jpeg=False)

    # bi-fragmented JPEG: base fragment ... gap ... second fragment
    jbytes, nclusters = pad_to_cluster(j3)
    split = nclusters // 2
    first = jbytes[:split * CLUSTER]
    rest = jbytes[split * CLUSTER:]
    n_rest = len(rest) // CLUSTER
    s1 = alloc(split)
    write(s1, first)
    gap = 3
    gap_start = alloc(gap)
    write(gap_start, b"DECOY-GAP-DATA" * 32 + b"\x00" * 32)
    s2 = alloc(n_rest)
    write(s2, rest)
    manifest["files"].append({
        "name": "photo_fragmented.jpg", "type": "jpeg-bi-fragmented",
        "size": len(jbytes),
        "layout": [[s1, s1 + split - 1], [gap_start, gap_start + gap - 1],
                   [s2, s2 + n_rest - 1]],
        "fragments": [[s1, s1 + split - 1], [s2, s2 + n_rest - 1]]})

    # decoy clusters that fake a header/footer
    for s in (60, 90, 120):
        clusters[s] = b"\xff\xd8\xff" + b"\x37" * (CLUSTER - 3)
    for s in (75, 105, 135):
        clusters[s] = b"\x99" * (CLUSTER - 2) + b"\xff\xd9"

    img_path = os.path.join(DS, "carve_image.raw")
    with open(img_path, "wb") as f:
        f.write(b"".join(clusters))
    man_path = os.path.join(DS, "carve_manifest.json")
    with open(man_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    return img_path, man_path


def _make_png():
    img = Image.new("RGB", (64, 64), (20, 120, 200))
    d = ImageDraw.Draw(img)
    d.ellipse([8, 8, 56, 56], fill=(255, 220, 0))
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return buf.getvalue()


# ------------------------------------------------------------------
# 2. FAT32 volume with live + deleted files
# ------------------------------------------------------------------

def build_fat32():
    reserved, nfats, fat_sectors = 2, 2, 4
    data_sectors = 64
    total_sectors = reserved + nfats * fat_sectors + data_sectors
    img = bytearray(total_sectors * CLUSTER)

    def put(sector, off, data):
        img[sector * CLUSTER + off: sector * CLUSTER + off + len(data)] = data

    # --- DBR ---
    put(0, 3, b"DFTESTFAT")
    struct.pack_into("<H", img, 11, CLUSTER)
    img[13] = 1                        # sectors per cluster
    struct.pack_into("<H", img, 14, reserved)
    img[16] = nfats
    struct.pack_into("<I", img, 32, total_sectors)
    struct.pack_into("<I", img, 36, fat_sectors)
    struct.pack_into("<I", img, 44, 2)  # root cluster
    struct.pack_into("<H", img, 48, 1)  # fsinfo
    struct.pack_into("<H", img, 50, 6)  # backup boot
    img[71:82] = b"DFTOOLKIT  ".ljust(11)
    img[82:90] = b"FAT32   "
    img[510:512] = b"\x55\xAA"

    def cl_off(c):
        data_start = reserved + nfats * fat_sectors
        return (data_start + (c - 2)) * CLUSTER

    # --- FAT ---
    fat = [0] * (fat_sectors * CLUSTER // 4)
    fat[0], fat[1] = 0xFFFFFFF8, 0xFFFFFFFF
    fat[2] = 0xFFFFFFFF                       # root dir EOC
    # file1: clusters 3..8 (6 clusters, ~3000 bytes)
    for c in range(3, 8):
        fat[c] = c + 1
    fat[8] = 0xFFFFFFFF
    fat[9] = 0xFFFFFFFF                       # notes.txt, 1 cluster
    # deleted file: clusters 10..13 — chain cleared by the OS
    for c in range(10, 14):
        fat[c] = 0

    for i, v in enumerate(fat):
        struct.pack_into("<I", img, reserved * CLUSTER + i * 4, v)

    # --- file data ---
    jpeg, _ = make_image(120, 90, 11)
    data1, n1 = pad_to_cluster(jpeg)          # 6 clusters
    put(0, 0, b"")                             # no-op for readability
    img[cl_off(3): cl_off(3) + len(data1)] = data1
    txt = b"Case notes: EVIDENCE marker found in sector log.\n" * 8
    txt = txt[:500].ljust(CLUSTER, b"\x00")
    img[cl_off(9): cl_off(9) + CLUSTER] = txt
    secret, _ = make_image(100, 80, 12)
    n_sec = -(-len(secret) // CLUSTER)
    img[cl_off(10): cl_off(10) + n_sec * CLUSTER] = \
        secret.ljust(n_sec * CLUSTER, b"\x00")

    # --- root directory (cluster 2) ---
    def dirent(name83, attr, first_cluster, size, deleted=False, wr_date=0x5A01):
        # 0x5A01 = 2025-09-01 (year 45, month 9, day 1); time 12:00
        if "." in name83:
            base, ext = name83.upper().split(".", 1)
        else:
            base, ext = name83.upper(), ""
        e = bytearray(32)
        if deleted:
            e[0] = 0xE5
            e[1:8] = base[1:8].ljust(7, " ").encode("ascii")
        else:
            e[0:8] = base[:8].ljust(8, " ").encode("ascii")
        e[8:11] = ext.ljust(3, " ").encode("ascii")
        e[11] = attr
        struct.pack_into("<H", e, 14, 0x6000)   # 12:00:00
        struct.pack_into("<H", e, 16, wr_date)
        struct.pack_into("<H", e, 18, wr_date)
        struct.pack_into("<H", e, 22, 0x6000)
        struct.pack_into("<H", e, 24, wr_date)
        struct.pack_into("<H", e, 26, first_cluster)
        struct.pack_into("<I", e, 28, size)
        return bytes(e)

    start = cl_off(2)
    img[start: start + 32] = dirent("PHOTO1.JPG", 0x20, 3, len(jpeg))
    img[start + 32: start + 64] = dirent("NOTES.TXT", 0x20, 9, 500)
    img[start + 64: start + 96] = dirent("SECRET.JPG", 0x20, 10, len(secret),
                                         deleted=True)

    path = os.path.join(DS, "fs_fat32.img")
    with open(path, "wb") as f:
        f.write(img)
    return path, {"jpeg": len(jpeg), "secret": secret}


# ------------------------------------------------------------------
# 3. NTFS $MFT records (incl. timestomping case)
# ------------------------------------------------------------------

def build_ntfs():
    from dftoolkit.utils.timeconv import dt_to_filetime
    import datetime as dtm

    T = dtm.datetime(2026, 12, 1, 9, 0, 0, tzinfo=dtm.timezone.utc)
    T2 = dtm.datetime(2024, 1, 1, 0, 0, 0, tzinfo=dtm.timezone.utc)   # forged

    def attr_resident(atype, content, name=b""):
        # standard 24-byte resident attribute header
        nh = len(name) // 2
        coff = 0x18 + nh * 2
        total = coff + len(content)
        total += (8 - total % 8) % 8
        a = struct.pack("<II", atype, total)
        a += bytes([0, nh])                      # non-resident flag, name length
        a += struct.pack("<HHHH", 0x18, 0, 0, len(content))
        a += struct.pack("<H", coff) + b"\x00\x00\x00\x00"  # + indexed/pad
        a += name + content
        a += b"\x00" * (total - len(a))
        return a

    def file_record(recnum, name, si_t, fn_t, data=b"CaseFileData" * 3):
        attrs = b""
        si = struct.pack("<QQQQ", dt_to_filetime(si_t), dt_to_filetime(si_t),
                         dt_to_filetime(si_t), dt_to_filetime(si_t))
        si += b"\x00" * 0x30
        attrs += attr_resident(0x10, si)
        fn = struct.pack("<Q", 5 << 48)     # parent root
        fn += struct.pack("<QQQQ", dt_to_filetime(fn_t), dt_to_filetime(fn_t),
                          dt_to_filetime(fn_t), dt_to_filetime(fn_t))
        fn += struct.pack("<QQ", len(data), len(data))
        fn += struct.pack("<II", 0, 0)
        nm = name.encode("utf-16le")
        fn += bytes([len(name), 3]) + nm
        attrs += attr_resident(0x30, fn)
        attrs += attr_resident(0x80, data)
        rec = bytearray(1024)
        rec[0:4] = b"FILE"
        struct.pack_into("<H", rec, 0x2A, 0x30)   # USA offset
        struct.pack_into("<H", rec, 0x2C, 3)      # USA count: seq + 2 sectors
        struct.pack_into("<H", rec, 0x14, 0x38)   # attributes offset
        struct.pack_into("<H", rec, 0x16, 0x01)   # in use
        struct.pack_into("<I", rec, 0x2C + 0, recnum)  # unused slot
        rec[0x38: 0x38 + len(attrs)] = attrs
        struct.pack_into("<I", rec, 0x18, recnum)
        # update sequence fixup
        seq = 0x1111
        struct.pack_into("<H", rec, 0x30, seq)
        fix1 = rec[510:512]
        fix2 = rec[1022:1024]
        rec[510:512] = struct.pack("<H", seq)
        rec[1022:1024] = struct.pack("<H", seq)
        struct.pack_into("<H", rec, 0x32, int.from_bytes(fix1, "little"))
        struct.pack_into("<H", rec, 0x34, int.from_bytes(fix2, "little"))
        return bytes(rec)

    recs = b"".join([
        file_record(0, "root.txt", T, T, b"rootdir"),
        file_record(1, "report.docx", T, T),           # clean: SI == FN
        file_record(2, "evidence.jpg", T, T2, b"JPEGDATA" * 20),  # stomped
    ])
    path = os.path.join(DS, "mft_records.bin")
    with open(path, "wb") as f:
        f.write(recs)
    return path


# ------------------------------------------------------------------
# 4. Orphan JPEG fragment + reference
# ------------------------------------------------------------------

def build_orphan():
    ref, _ = make_image(320, 240, 21, quality=85)
    ref_path = os.path.join(DS, "ref.jpg")
    with open(ref_path, "wb") as f:
        f.write(ref)
    # extract entropy stream: after SOS segment up to EOI
    i = 2
    sos_end = None
    while i < len(ref) - 1:
        assert ref[i] == 0xFF
        m = ref[i + 1]
        seglen = int.from_bytes(ref[i + 2:i + 4], "big")
        if m == 0xDA:
            sos_end = i + 2 + seglen
            break
        i += 2 + seglen
    eoi = ref.rfind(b"\xff\xd9")
    entropy = ref[sos_end: eoi]
    # orphan = middle chunk (no SOI/EOI, no tables)
    frag = entropy[len(entropy) // 4: 3 * len(entropy) // 4]
    frag_path = os.path.join(DS, "orphan_fragment.bin")
    with open(frag_path, "wb") as f:
        f.write(frag)
    return ref_path, frag_path, len(entropy)


# ------------------------------------------------------------------
# 5. Copy-move forgery + EXIF datasets
# ------------------------------------------------------------------

def build_forgery():
    _, base = make_image(512, 512, 31, quality=92)
    # copy-move: duplicate a textured patch inside the image
    patch = base.crop((100, 100, 180, 180))
    tampered = base.copy()
    tampered.paste(patch, (300, 250))
    clean_path = os.path.join(DS, "copymove_clean.jpg")
    tamp_path = os.path.join(DS, "copymove_tampered.jpg")
    base.save(clean_path, "JPEG", quality=92)
    tampered.save(tamp_path, "JPEG", quality=92)

    # ELA: paste from a differently-compressed source
    _, other = make_image(512, 512, 77, quality=60)
    ela_img = base.copy()
    ela_img.paste(other.crop((200, 200, 280, 280)), (350, 350))
    ela_path = os.path.join(DS, "spliced.jpg")
    ela_img.save(ela_path, "JPEG", quality=92)
    return clean_path, tamp_path, ela_path


def _build_exif_bytes(main_thumb_jpeg):
    """Hand-rolled EXIF APP1 payload: TIFF/II, IFD0 (Make/Model/DateTime),
    IFD1 with an embedded thumbnail (Compression=6). Each IFD entry is
    exactly 12 bytes: tag(2)+type(2)+count(4)+value(4)."""
    e = "<"
    tiff = bytearray(b"II" + struct.pack(e + "H", 42) + struct.pack(e + "I", 8))

    def ascii_val(s):
        return s.encode("ascii") + b"\x00"

    make_v = ascii_val("Canon")
    model_v = ascii_val("Canon EOS R6")
    date_v = ascii_val("2026:12:01 10:00:00")

    ifd1_off = 8 + 2 + 3 * 12 + 4                  # IFD1 right after IFD0
    n1 = 6                                         # 6 IFD1 entries below
    data_off = ifd1_off + 2 + n1 * 12 + 4          # value area after IFD1
    off_make = data_off
    off_model = off_make + len(make_v)
    off_date = off_model + len(model_v)
    off_xres = off_date + len(date_v)
    off_yres = off_xres + 8
    off_thumb = off_yres + 8

    def entry(tag, ftype, count, value4):
        assert len(value4) == 4
        return struct.pack(e + "HHI", tag, ftype, count) + value4

    ifd0 = bytearray()
    ifd0 += struct.pack(e + "H", 3)
    ifd0 += entry(0x010F, 2, len(make_v), struct.pack(e + "I", off_make))
    ifd0 += entry(0x0110, 2, len(model_v), struct.pack(e + "I", off_model))
    ifd0 += entry(0x0132, 2, len(date_v), struct.pack(e + "I", off_date))
    ifd0 += struct.pack(e + "I", ifd1_off)          # next IFD -> IFD1

    thumb_len = len(main_thumb_jpeg)
    ifd1 = bytearray()
    ifd1 += struct.pack(e + "H", n1)
    ifd1 += entry(0x0103, 3, 1, struct.pack(e + "H", 6) + b"\x00\x00")
    ifd1 += entry(0x011A, 5, 1, struct.pack(e + "I", off_xres))
    ifd1 += entry(0x011B, 5, 1, struct.pack(e + "I", off_yres))
    ifd1 += entry(0x0128, 3, 1, struct.pack(e + "H", 2) + b"\x00\x00")
    ifd1 += entry(0x0201, 4, 1, struct.pack(e + "I", off_thumb))
    ifd1 += entry(0x0202, 4, 1, struct.pack(e + "I", thumb_len))
    ifd1 += struct.pack(e + "I", 0)                  # no IFD2

    data_area = (make_v + model_v + date_v +
                 struct.pack(e + "II", 72, 1) +       # XRes rational
                 struct.pack(e + "II", 72, 1) +       # YRes rational
                 main_thumb_jpeg)

    tiff += ifd0 + ifd1 + data_area
    app1 = b"Exif\x00\x00" + bytes(tiff)
    return app1


def build_exif():
    _, img = make_image(240, 180, 41, quality=95)
    thumb = img.copy()
    thumb.thumbnail((80, 60))
    tb = io.BytesIO()
    thumb.save(tb, "JPEG", quality=90)
    exif_payload = _build_exif_bytes(tb.getvalue())

    clean_path = os.path.join(DS, "exif_clean.jpg")
    out = bytearray(b"\xff\xd8")
    app1 = b"\xff\xe1" + struct.pack(">H", len(exif_payload) + 2) + exif_payload
    out += app1 + img.tobytes()
    # embed original JPEG body (without its own SOI)
    body = io.BytesIO()
    img.save(body, "JPEG", quality=95)
    raw = body.getvalue()
    out = bytearray(raw[:2] + app1 + raw[2:])
    with open(clean_path, "wb") as f:
        f.write(out)

    stripped_path = os.path.join(DS, "exif_stripped.jpg")
    Image.open(clean_path).save(stripped_path, "JPEG", quality=95)
    return clean_path, stripped_path


# ------------------------------------------------------------------
# 6. GPT disk image (protective MBR + GPT header + 2 partitions)
# ------------------------------------------------------------------

def _guid_bytes(d0, d1, d2, rest: bytes):
    return (struct.pack("<IHH", d0, d1, d2) + rest)


def build_gpt_disk():
    SECT = 512
    total = 64
    disk = bytearray(total * SECT)

    # --- protective MBR (LBA 0) ---
    e = bytearray(16)
    e[4] = 0xEE
    struct.pack_into("<I", e, 8, 1)
    struct.pack_into("<I", e, 12, total - 1)
    disk[446:462] = e
    disk[510:512] = b"\x55\xAA"
    disk[424:428] = b"\xDE\xAD\xBE\xEF"          # disk signature

    # --- GPT header (LBA 1) ---
    hdr = bytearray(92)
    hdr[0:8] = b"EFI PART"
    struct.pack_into("<I", hdr, 8, 0x00010000)
    struct.pack_into("<I", hdr, 12, 92)
    struct.pack_into("<Q", hdr, 24, 1)            # current LBA
    struct.pack_into("<Q", hdr, 32, total - 1)    # backup LBA
    struct.pack_into("<Q", hdr, 40, 6)            # first usable
    struct.pack_into("<Q", hdr, 48, total - 2)    # last usable
    disk_guid = _guid_bytes(0x1A2B3C4D, 0x1111, 0x2222,
                            bytes(range(0x10, 0x18)))
    hdr[56:72] = disk_guid
    struct.pack_into("<Q", hdr, 72, 2)            # entry LBA
    struct.pack_into("<I", hdr, 80, 16)           # num entries
    struct.pack_into("<I", hdr, 84, 128)          # entry size

    # --- entries (LBA 2..) ---
    def entry(type_guid, part_guid, first, last, name):
        b = bytearray(128)
        b[0:16] = type_guid
        b[16:32] = part_guid
        struct.pack_into("<Q", b, 32, first)
        struct.pack_into("<Q", b, 40, last)
        nm = name.encode("utf-16le")[:72]
        b[56:56 + len(nm)] = nm
        return bytes(b)

    efi_guid = _guid_bytes(0xC12A7328, 0xF81F, 0x11D2,
                           bytes.fromhex("BA4B00A0C93EC93B"))
    msft_guid = _guid_bytes(0xEBD0A0A2, 0xB9E5, 0x4433,
                            bytes.fromhex("87C068B6B72699C7"))
    p1 = entry(efi_guid, _guid_bytes(0xAAAABBBB, 0x3333, 0x4444,
                                     bytes(range(0x20, 0x28))), 8, 15, "EFI")
    p2 = entry(msft_guid, _guid_bytes(0xCCCCDDDD, 0x5555, 0x6666,
                                      bytes(range(0x30, 0x38))), 16, 31, "DATA")
    entries = p1 + p2
    import zlib
    struct.pack_into("<I", hdr, 88, zlib.crc32(entries) & 0xFFFFFFFF)
    hdr_crc = zlib.crc32(bytes(hdr)) & 0xFFFFFFFF
    struct.pack_into("<I", hdr, 16, hdr_crc)

    disk[SECT:SECT + 92] = hdr
    disk[2 * SECT: 2 * SECT + len(entries)] = entries
    # partition content markers
    disk[8 * SECT: 8 * SECT + 16] = b"EFI-SYSTEM-PART"
    disk[16 * SECT: 16 * SECT + 24] = b"DATA-PART-CO32026-EVIDENCE"

    path = os.path.join(DS, "gpt_disk.img")
    with open(path, "wb") as f:
        f.write(disk)
    return path


if __name__ == "__main__":
    carve_img, carve_man = build_carve_dataset()
    fat_img, info = build_fat32()
    mft = build_ntfs()
    ref, frag, ent_len = build_orphan()
    clean, tamp, spliced = build_forgery()
    exif_c, exif_s = build_exif()
    gpt = build_gpt_disk()
    print(json.dumps({
        "carve_image": carve_img, "carve_manifest": carve_man,
        "fat32": fat_img, "mft": mft, "ref": ref, "orphan": frag,
        "entropy_len": ent_len, "copymove_clean": clean,
        "copymove_tampered": tamp, "spliced": spliced,
        "exif_clean": exif_c, "exif_stripped": exif_s, "gpt_disk": gpt,
    }, indent=2))
