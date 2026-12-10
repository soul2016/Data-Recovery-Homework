"""Multi-type header/footer signature carving (Foremost / Scalpel style).

Course reference: FileCarving.pptx — "structure-based recovery": carve files
whose internal structure is self-describing by scanning for known header and
footer signatures and extracting everything in between.

Supported types (each with validation):
  jpg  — SOI..EOI, validated with the bit-precise JpegValidator
  png  — 8-byte signature .. IEND chunk, CRC-checked
  gif  — GIF87a/GIF89a .. trailer 0x3B
  pdf  — %PDF- .. %%EOF
  zip  — PK\x03\x04 .. PK\x05\x06 (end of central directory)
"""

import os
from dataclasses import dataclass, field

from .validators import JpegValidator

CLUSTER_SIZE = 512


@dataclass
class Signature:
    ftype: str
    ext: str
    headers: list           # list of (bytes, offset_in_header)
    footers: list           # list of (bytes, offset_in_footer)


SIGNATURES = [
    Signature("jpg", "jpg", [(b"\xff\xd8\xff", 0)], [(b"\xff\xd9", 1)]),
    Signature("png", "png", [(b"\x89PNG\r\n\x1a\n", 7)],
              [(b"IEND\xae\x42\x60\x82", 7)]),
    Signature("gif", "gif", [(b"GIF87a", 5), (b"GIF89a", 5)], [(b"\x00\x3b", 1)]),
    Signature("pdf", "pdf", [(b"%PDF-", 4)], [(b"%%EOF", 4)]),
    Signature("zip", "zip", [(b"PK\x03\x04", 3)], [(b"PK\x05\x06", 19)]),
]


@dataclass
class CarvedObject:
    ftype: str
    start_offset: int
    end_offset: int
    data: bytes
    valid: bool = True
    note: str = ""


@dataclass
class ScanReport:
    objects: list = field(default_factory=list)
    image_size: int = 0

    def summary(self):
        bytype = {}
        for o in self.objects:
            bytype.setdefault(o.ftype, 0)
            bytype[o.ftype] += 1
        return {"image_size": self.image_size, "objects": len(self.objects),
                "by_type": bytype,
                "valid": sum(1 for o in self.objects if o.valid)}


def _find_all(blob, needle):
    out = []
    start = 0
    while True:
        i = blob.find(needle, start)
        if i < 0:
            break
        out.append(i)
        start = i + 1
    return out


def _validate(blob, ftype):
    """Type-specific validation after extraction."""
    if ftype == "jpg":
        v = JpegValidator()
        return v.fast_check(blob) and v.decode(blob) is not None
    if ftype == "png":
        try:
            from PIL import Image
            import io as _io
            img = Image.open(_io.BytesIO(blob))
            img.load()
            return True
        except Exception:
            return False
    if ftype == "gif":
        return blob.startswith(b"GIF8") and blob.endswith(b"\x00\x3b")
    if ftype == "pdf":
        return blob.startswith(b"%PDF-") and b"%%EOF" in blob[-2048:]
    if ftype == "zip":
        return blob.startswith(b"PK\x03\x04")
    return True


def carve_scan(image_path, types=None, min_size=16, max_size=64 * 1024 * 1024):
    """Scan a raw image and carve every header..footer object.

    Pairing rule: each header is paired with the nearest following footer of
    the same type (parsimonious choice). Objects may nest (e.g. jpg inside
    zip); every header gets its own extraction attempt.
    """
    sigs = [s for s in SIGNATURES if not types or s.ftype in types]
    with open(image_path, "rb") as f:
        blob = f.read()
    report = ScanReport(image_size=len(blob))

    for sig in sigs:
        header_hits = []
        for hb, _ho in sig.headers:
            header_hits.extend(_find_all(blob, hb))
        footer_hits = []
        for fb, _fo in sig.footers:
            footer_hits.extend(_find_all(blob, fb) )
        header_hits.sort()
        footer_hits.sort()
        used_footers = set()
        for h in header_hits:
            cands = [f for f in footer_hits
                     if f >= h + min_size and f not in used_footers]
            if not cands:
                continue
            fpos = min(cands)
            end = fpos + max((len(fb) for fb, _ in sig.footers
                              if blob[fpos:fpos + len(fb)] == fb),
                             default=0)
            size = end - h
            if size < min_size or size > max_size:
                continue
            used_footers.add(fpos)
            data = blob[h:end]
            ok = _validate(data, sig.ftype)
            report.objects.append(CarvedObject(
                ftype=sig.ftype, start_offset=h, end_offset=end,
                data=data, valid=ok,
                note="" if ok else "validation failed (structure/decode)"))
    report.objects.sort(key=lambda o: o.start_offset)
    return report


def write_carved(report: ScanReport, out_dir):
    """Materialise carved objects as files: NNNN_type_offset.ext"""
    os.makedirs(out_dir, exist_ok=True)
    out = []
    for o in report.objects:
        name = f"{o.start_offset:08X}_{o.ftype}{'_INVALID' if not o.valid else ''}" \
               f"_{len(out):03d}.{_ext(o.ftype)}"
        path = os.path.join(out_dir, name)
        with open(path, "wb") as f:
            f.write(o.data)
        out.append(path)
    return out


def _ext(ftype):
    return {"jpg": "jpg", "png": "png", "gif": "gif",
            "pdf": "pdf", "zip": "zip"}[ftype]
