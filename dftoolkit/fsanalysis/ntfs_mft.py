"""NTFS $MFT record parsing: FILE records, attribute walk (0x10/0x30/0x80),
resident & non-resident attributes with data-run decoding, MACE timestamps
and timestomping detection ($SI vs $FN mismatch).

Course reference: FileSystem.pptx — NTFS structure, MACE time rules and
anti-forensics (timestomping) detection; ils/icat-style functionality.

Design notes
  * Works on a raw stream of MFT records (the synthetic test data is a bare
    $MFT; a real volume would pass the $MFT data attribute runs here).
  * Update-sequence fixup is applied for correctness (cluster-tip evidence).
  * Timestomping heuristic: Windows moves $FN times when a file is renamed
    or moved *into* a directory, so $FN.created >= $SI.created normally.
    A $FN created time EARLIER than $SI created (or huge drift) is the
    classic signature of timestomping tools that only rewrite $SI.
"""

import struct
from dataclasses import dataclass, field

from ..utils.timeconv import filetime_to_dt

MAGIC_FILE = b"FILE"
ATTR_SI = 0x10      # $STANDARD_INFORMATION
ATTR_FN = 0x30      # $FILE_NAME
ATTR_DATA = 0x80    # $DATA
ATTR_LIST = ["0x10 $STANDARD_INFORMATION", "0x30 $FILE_NAME",
             "0x80 $DATA"]


@dataclass
class Timestamps:
    created: object = None
    modified: object = None
    mft_modified: object = None
    accessed: object = None


@dataclass
class Attribute:
    atype: int
    name: str
    resident: bool
    content: bytes = b""              # resident payload
    runs: list = field(default_factory=list)   # non-resident: [(vcn, lcn, len)]
    alloc_size: int = 0
    real_size: int = 0


@dataclass
class MftRecord:
    record_num: int
    in_use: bool
    attributes: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    timestomping: bool = False
    stomping_reason: str = ""

    def find(self, atype):
        for a in self.attributes:
            if a.atype == atype:
                return a
        return None


def _apply_fixup(record, usa_offset, usa_count):
    """Apply the update sequence array (cluster-tip safety)."""
    if usa_count <= 1 or usa_offset + usa_count * 2 > len(record):
        return record, []
    us = record[usa_offset:usa_offset + 2]           # sequence value
    out = bytearray(record)
    replaced = []
    for i in range(1, usa_count):
        pos = i * 512 - 2
        if pos + 2 > len(out):
            break
        replaced.append(bytes(out[pos:pos + 2]))
        out[pos:pos + 2] = record[usa_offset + i * 2: usa_offset + i * 2 + 2]
    if bytes(out[usa_offset:usa_offset + 2]) != us:
        pass  # sequence mismatch tolerated for educational data
    return bytes(out), replaced


def parse_record(blob, record_num=0):
    """Parse one 1024-byte MFT record."""
    if blob[0:4] != MAGIC_FILE:
        rec = MftRecord(record_num=record_num, in_use=False)
        rec.warnings.append("magic 'FILE' missing")
        return rec
    usa_off = struct.unpack("<H", blob[0x2A:0x2C])[0]
    usa_cnt = struct.unpack("<H", blob[0x2C:0x2E])[0]
    data, _ = _apply_fixup(blob, usa_off, usa_cnt)
    flags = struct.unpack("<H", data[0x16:0x18])[0]
    rec = MftRecord(record_num=record_num, in_use=bool(flags & 0x01))
    attr_off = struct.unpack("<H", data[0x14:0x16])[0]
    i = attr_off
    while i + 8 <= len(data):
        atype = struct.unpack("<I", data[i:i + 4])[0]
        if atype == 0xFFFFFFFF:
            break
        alen = struct.unpack("<I", data[i + 4:i + 8])[0]
        if alen < 8 or i + alen > len(data):
            rec.warnings.append(f"attribute 0x{atype:X}: bad length {alen}")
            break
        content = data[i:i + alen]
        rec.attributes.append(_parse_attr(content))
        i += alen
    _check_timestomping(rec)
    return rec


def _parse_attr(a):
    atype = struct.unpack("<I", a[0:4])[0]
    nonres = a[8]
    name_len = a[9]
    name = a[struct.unpack("<H", a[10:12])[0]:
              struct.unpack("<H", a[10:12])[0] + name_len * 2].decode(
        "utf-16le", "replace") if name_len else ""
    attr = Attribute(atype=atype, name=name, resident=(nonres == 0))
    if nonres == 0:
        cl = struct.unpack("<H", a[0x10:0x12])[0]
        co = struct.unpack("<H", a[0x12:0x14])[0]
        attr.content = a[co:co + cl]
    else:
        attr.runs = parse_data_runs(a[struct.unpack("<H", a[0x20:0x22])[0]:])
        attr.alloc_size = struct.unpack("<Q", a[0x28:0x30])[0]
        attr.real_size = struct.unpack("<Q", a[0x30:0x38])[0]
    return attr


def parse_data_runs(blob):
    """Decode NTFS data runs -> [(start_vcn, lcn, length)] (lcn None = sparse).

    Run header byte: low nibble = length-field size, high nibble = offset-
    field size; offset is signed (relative), a zero header terminates.
    """
    runs = []
    lcn = 0
    i = 0
    while i < len(blob):
        h = blob[i]
        if h == 0:
            break
        ll, lo = h & 0x0F, (h >> 4) & 0x0F
        i += 1
        if ll == 0 or lo == 0 or i + ll + lo > len(blob):
            break
        length = int.from_bytes(blob[i:i + ll], "little")
        i += ll
        off_bytes = blob[i:i + lo]
        i += lo
        offset = int.from_bytes(off_bytes, "little", signed=True)
        if offset == 0:
            runs.append((None, None, length))          # sparse run
        else:
            lcn += offset
            runs.append((None, lcn, length))
    # fill in VCNs
    vcn = 0
    out = []
    for (_, l, n) in runs:
        out.append((vcn, l, n))
        vcn += n
    return out


def _timestamps_from_content(c):
    return Timestamps(
        created=filetime_to_dt(c[0x00:0x08]),
        modified=filetime_to_dt(c[0x08:0x10]),
        mft_modified=filetime_to_dt(c[0x10:0x18]),
        accessed=filetime_to_dt(c[0x18:0x20]))


def si_timestamps(rec):
    a = rec.find(ATTR_SI)
    return _timestamps_from_content(a.content) if a and len(a.content) >= 0x20 else None


def fn_timestamps(rec):
    a = rec.find(ATTR_FN)
    if a and len(a.content) >= 0x30:
        return _timestamps_from_content(a.content[0x08:0x28])
    return None


def file_name(rec):
    a = rec.find(ATTR_FN)
    if not a:
        return None
    c = a.content
    nlen = c[0x40]
    return c[0x42:0x42 + nlen * 2].decode("utf-16le", "replace")


def file_size(rec):
    a = rec.find(ATTR_DATA)
    if not a:
        return None
    return a.real_size if not a.resident else len(a.content)


TIMESTAMP_DELTA_LIMIT = 3600  # 1 hour: allowed SI/FN drift, in seconds


def _check_timestomping(rec):
    si, fn = si_timestamps(rec), fn_timestamps(rec)
    if not si or not fn or not si.created or not fn.created:
        return
    delta = (fn.created - si.created).total_seconds()
    # Rule 1: $FN created must not predate $SI created (rename/move only
    # moves $FN forward). Rule 2: drift beyond the limit is suspicious.
    if delta < -2:
        rec.timestomping = True
        rec.stomping_reason = (
            f"$FN created ({fn.created}) is EARLIER than $SI created "
            f"({si.created}) — the file was renamed/moved into this "
            f"directory after creation, so $FN.created must be >= $SI.created")
    elif abs(delta) > TIMESTAMP_DELTA_LIMIT:
        rec.timestomping = True
        rec.stomping_reason = (
            f"$SI/$FN created-time drift {delta:.0f}s exceeds "
            f"{TIMESTAMP_DELTA_LIMIT}s")


def parse_mft_stream(image_path, offset=0, length=None, record_size=1024):
    """Parse a sequence of MFT records from a raw image/bare $MFT blob."""
    import os
    fsize = os.path.getsize(image_path)
    if length is None:
        length = fsize - offset
    out = []
    with open(image_path, "rb") as f:
        f.seek(offset)
        n = 0
        while n * record_size < length:
            blob = f.read(record_size)
            if len(blob) < record_size:
                break
            if blob[0:4] == MAGIC_FILE:
                out.append(parse_record(blob, record_num=n))
            n += 1
    return out


def to_dict(rec: MftRecord):
    si, fn = si_timestamps(rec), fn_timestamps(rec)
    data = rec.find(ATTR_DATA)
    return {
        "record": rec.record_num,
        "in_use": rec.in_use,
        "name": file_name(rec),
        "size": file_size(rec),
        "resident_data": bool(data and data.resident) if data else None,
        "data_runs": [{"vcn": v, "lcn": l, "len": n} for v, l, n in
                      (data.runs if data and not data.resident else [])],
        "si": {k: str(v) for k, v in vars(si).items()} if si else None,
        "fn": {k: str(v) for k, v in vars(fn).items()} if fn else None,
        "timestomping": rec.timestomping,
        "stomping_reason": rec.stomping_reason,
        "warnings": rec.warnings,
    }
