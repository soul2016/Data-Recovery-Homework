"""JPEG header authentication: EXIF structure parsing, IFD walkthrough,
thumbnail verification and quantization-table camera signatures.

Course reference: Image Forgery Detection 2026.pptx — "JPEG header
authentication": EXIF contains 5 IFDs (IFD0, ExifIFD, GPS, IFD1 thumbnail,
InteropIFD); the quantization tables act as a camera signature; a mismatch
between the thumbnail and the main image (or missing/duplicated metadata)
indicates tampering or double compression.
"""

import io
import struct
import hashlib
from dataclasses import dataclass, field

from PIL import Image


@dataclass
class IfdEntry:
    tag: int
    ftype: int
    count: int
    value_offset: int
    raw: bytes


@dataclass
class ExifInfo:
    endian: str = "?"              # "<" little / ">" big
    ifd0_offset: int = 0
    ifd0: dict = field(default_factory=dict)      # tag -> IfdEntry
    exif_ifd: dict = field(default_factory=dict)
    gps_ifd: dict = field(default_factory=dict)
    tiff: bytes = b""              # full TIFF blob (APP1 payload after 'Exif\0\0')
    tiff_file_offset: int = 0      # absolute file offset of the TIFF header
    thumbnail_offset: int = 0      # absolute file offset of thumbnail JPEG
    thumbnail_length: int = 0
    quant_tables: list = field(default_factory=list)   # (pq, tq, 64 bytes)
    sof_width: int = 0
    sof_height: int = 0
    has_exif: bool = False
    warnings: list = field(default_factory=list)


TAG_NAMES = {
    0x010F: "Make", 0x0110: "Model", 0x0112: "Orientation",
    0x0132: "DateTime", 0x8769: "ExifIFDPointer", 0x8825: "GPSIFDPointer",
    0x0201: "ThumbnailOffset", 0x0202: "ThumbnailLength",
    0x9003: "DateTimeOriginal", 0x9004: "DateTimeDigitized",
    0x9102: "PixelXDimension", 0xA002: "PixelYDimension", 0xA001: "ColorSpace",
    0x9286: "UserComment", 0x927C: "MakerNote",
}


def parse_exif(jpeg_path_or_bytes):
    """Parse APP1/EXIF + DQT + SOF of a JPEG file. Returns ExifInfo."""
    if isinstance(jpeg_path_or_bytes, (bytes, bytearray)):
        data = bytes(jpeg_path_or_bytes)
    else:
        with open(jpeg_path_or_bytes, "rb") as f:
            data = f.read()
    info = ExifInfo()
    i = 2
    while i < len(data) - 3:
        if data[i] != 0xFF:
            break
        m = data[i + 1]
        if m == 0xD8 or m == 0x00 or 0xD0 <= m <= 0xD7:
            i += 1
            continue
        if m == 0xD9 or m == 0xDA:
            break
        if i + 4 > len(data):
            break
        seglen = int.from_bytes(data[i + 2:i + 4], "big")
        seg = data[i + 4:i + 2 + seglen]
        if m == 0xE1 and seg.startswith(b"Exif\x00\x00"):
            info.has_exif = True
            info.tiff = seg[6:]
            info.tiff_file_offset = i + 4 + 6
            _parse_tiff(seg[6:], info)
        elif m == 0xDB:                      # DQT
            p = 0
            while p < len(seg):
                pq = seg[p] >> 4
                tq = seg[p] & 0x0F
                p += 1
                n = 64 * (2 if pq else 1)
                info.quant_tables.append((pq, tq, seg[p:p + n]))
                p += n
        elif m in (0xC0, 0xC1):
            info.sof_height = int.from_bytes(seg[1:3], "big")
            info.sof_width = int.from_bytes(seg[3:5], "big")
        i += 2 + seglen
    return info


def _parse_tiff(tiff: bytes, info: ExifInfo):
    order = tiff[0:2]
    if order == b"II":
        info.endian = "<"
    elif order == b"MM":
        info.endian = ">"
    else:
        info.warnings.append("bad TIFF byte order mark")
        return
    ifd0 = int.from_bytes(tiff[4:8], "big" if info.endian == ">" else "little")
    info.ifd0_offset = ifd0
    next_ifd = _read_ifd(tiff, ifd0, info, info.ifd0)
    exif_ptr = info.ifd0.get(0x8769)
    if exif_ptr is not None:
        _read_ifd(tiff, _val_int(exif_ptr, info.endian), info, info.exif_ifd, no_chain=True)
    gps_ptr = info.ifd0.get(0x8825)
    if gps_ptr is not None:
        _read_ifd(tiff, _val_int(gps_ptr, info.endian), info, info.gps_ifd, no_chain=True)
    # IFD1 (thumbnail) is the 'next IFD' chained after IFD0
    if next_ifd:
        thumb_ifd = {}
        _read_ifd(tiff, next_ifd, info, thumb_ifd, no_chain=True)
        t1 = thumb_ifd.get(0x0201)
        t2 = thumb_ifd.get(0x0202)
        if t1 and t2:
            # thumbnail offset is relative to the TIFF header start
            info.thumbnail_offset = info.tiff_file_offset + _val_int(t1, info.endian)
            info.thumbnail_length = _val_int(t2, info.endian)


def _read_ifd(tiff, offset, info, store, no_chain=False):
    e = "little" if info.endian == "<" else "big"
    try:
        n = int.from_bytes(tiff[offset:offset + 2], e)
    except Exception:
        info.warnings.append(f"IFD at {offset} out of range")
        return 0
    for k in range(n):
        po = offset + 2 + k * 12
        if po + 12 > len(tiff):
            break
        tag = int.from_bytes(tiff[po:po + 2], e)
        ftype = int.from_bytes(tiff[po + 2:po + 4], e)
        count = int.from_bytes(tiff[po + 4:po + 8], e)
        store[tag] = IfdEntry(tag, ftype, count, po + 8, tiff[po + 8:po + 12])
    if no_chain:
        return 0
    nx = offset + 2 + n * 12
    if nx + 4 <= len(tiff):
        return int.from_bytes(tiff[nx:nx + 4], e)
    return 0


_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8, 11: 4, 12: 8}


def _val_int(entry: IfdEntry, endian="<"):
    return int.from_bytes(entry.raw[:4],
                          "little" if endian == "<" else "big")


def _read_value(data, entry: IfdEntry, endian):
    size = _SIZES.get(entry.ftype, 1) * entry.count
    if size <= 4:
        raw = entry.raw[:size]
    else:
        off = int.from_bytes(entry.raw[:4],
                             "little" if endian == "<" else "big")
        raw = data[off:off + size]
    return raw


def get_string(info: ExifInfo, tiff: bytes, ifd, tag):
    entry = ifd.get(tag)
    if entry is None:
        return None
    raw = _read_value(tiff, entry, info.endian)
    return raw.rstrip(b"\x00").decode("ascii", "replace")


def quant_signature(info: ExifInfo):
    """MD5 of the luma+chroma quantization tables (the 'camera signature')."""
    if not info.quant_tables:
        return None
    h = hashlib.md5()
    for _pq, _tq, tbl in sorted(info.quant_tables, key=lambda t: t[1]):
        h.update(tbl)
    return h.hexdigest()


def thumbnail_image(info: ExifInfo, jpeg_bytes: bytes):
    """Extract and decode the embedded thumbnail, if present."""
    if not info.thumbnail_length:
        return None
    blob = jpeg_bytes[info.thumbnail_offset:
                      info.thumbnail_offset + info.thumbnail_length]
    try:
        img = Image.open(io.BytesIO(blob))
        img.load()
        return img
    except Exception:
        return None


def authenticate(jpeg_path):
    """Full header-authentication report used by tests and the CLI.

    Checks (course PPT):
      C1  EXIF container present and TIFF structure well-formed
      C2  Make/Model/DateTime present (camera metadata completeness)
      C3  thumbnail present AND its aspect ratio consistent with the main
          image (a re-saved/tampered file often loses or breaks the thumbnail)
      C4  quantization tables present (needed for the camera signature)
      C5  double-compression heuristic: 8x8 blockiness of the luminance
          channel (high-frequency energy periodicity at period 8) — used as
          an indicator, reported not decided here.
    """
    with open(jpeg_path, "rb") as f:
        blob = f.read()
    info = parse_exif(blob)
    checks = {}

    checks["C1_exif_structure"] = info.has_exif and info.ifd0_offset > 0
    make = get_string(info, info.tiff, info.ifd0, 0x010F) if info.has_exif else None
    model = get_string(info, info.tiff, info.ifd0, 0x0110) if info.has_exif else None
    checks["C2_camera_metadata"] = bool(make and model)
    checks["make"] = make
    checks["model"] = model

    thumb = thumbnail_image(info, blob) if info.has_exif else None
    if thumb is not None and info.sof_width:
        ratio_t = thumb.width / max(thumb.height, 1)
        ratio_m = info.sof_width / max(info.sof_height, 1)
        checks["C3_thumbnail_consistent"] = abs(ratio_t - ratio_m) / ratio_m < 0.15
        checks["thumbnail_size"] = [thumb.width, thumb.height]
    else:
        checks["C3_thumbnail_consistent"] = None      # no thumbnail at all

    qs = quant_signature(info)
    checks["C4_quant_tables"] = len(info.quant_tables)
    checks["quant_signature"] = qs

    import numpy as np
    img = Image.open(io.BytesIO(blob)).convert("L")
    a = np.asarray(img, dtype=np.float32)
    # 8x8 blockiness: mean gradient across block boundaries vs inside blocks
    gx = np.abs(np.diff(a, axis=1))
    boundary = [float(gx[:, c].mean()) for c in range(7, a.shape[1] - 1, 8)]
    inside = [float(gx[:, c].mean()) for c in range(3, a.shape[1] - 1, 8)]
    if boundary and inside:
        checks["C5_blockiness_ratio"] = float(np.mean(boundary) / max(np.mean(inside), 1e-6))
    else:
        checks["C5_blockiness_ratio"] = None

    # Verdict: structural header problems decide; the blockiness metric is
    # reported as an indicator (it depends on image content, not only on
    # compression history).
    verdict_suspicious = (
        checks["C1_exif_structure"] is False or
        checks["C3_thumbnail_consistent"] is False)
    return {
        "file": str(jpeg_path),
        "checks": checks,
        "suspicious": bool(verdict_suspicious),
        "warnings": info.warnings,
    }
