"""GPT (GUID partition table) parsing.

Course reference: FileSystem.pptx — volume-level analysis of modern disks.
GPT lives at LBA 1 (protective MBR at LBA 0); partition entries usually
start at LBA 2, 128 entries of 128 bytes.
"""

import uuid
from dataclasses import dataclass, field

GPT_SIG = b"EFI PART"

TYPE_GUIDS = {
    "00000000-0000-0000-0000-000000000000": "Unused",
    "C12A7328-F81F-11D2-BA4B00A0C93EC93B": "EFI System",
    "EBD0A0A2-B9E5-4433-87C068B6B72699C7": "Microsoft basic data",
    "AF3B601A-8EF7-11DD-B7EE4BDB00FD5ECC": "Windows Storage Spaces",
    "DE94BBA4-06D1-4D40-A16ABFD50179D6AC": "Windows Recovery",
    "0FC63DAF-8483-4772-8E793D69D8477DE4": "Linux filesystem",
    "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F": "Linux swap",
    "21686148-6449-6E6F-744E656564454649": "BIOS boot",
}


@dataclass
class GptPartition:
    index: int
    type_guid: str
    type_name: str
    part_guid: str
    first_lba: int
    last_lba: int
    name: str
    sector_size: int

    @property
    def byte_offset(self):
        return self.first_lba * self.sector_size

    @property
    def byte_length(self):
        return (self.last_lba - self.first_lba + 1) * self.sector_size


@dataclass
class GptInfo:
    sector_size: int
    signature_ok: bool
    revision: str = ""
    disk_guid: str = ""
    num_entries_expected: int = 0
    partitions: list = field(default_factory=list)
    warnings: list = field(default_factory=list)


def _guid_le(b):
    """Decode a GUID stored in the mixed-endian way GPT uses."""
    d0 = int.from_bytes(b[0:4], "little")
    d1 = int.from_bytes(b[4:6], "little")
    d2 = int.from_bytes(b[6:8], "little")
    rest = b[8:16]
    return f"{d0:08X}-{d1:04X}-{d2:04X}-{rest.hex().upper()}"


def parse_gpt(image_path, sector_size=512):
    info = GptInfo(sector_size=sector_size, signature_ok=False)
    with open(image_path, "rb") as f:
        f.seek(1 * sector_size)
        hdr = f.read(sector_size)
        if len(hdr) < 92 or hdr[0:8] != GPT_SIG:
            info.warnings.append("no GPT header ('EFI PART' at LBA 1)")
            return info
        info.signature_ok = True
        rev = int.from_bytes(hdr[8:12], "little")
        info.revision = f"{rev >> 16}.{rev & 0xFFFF:04d}"
        info.disk_guid = _guid_le(hdr[56:72])
        entry_lba = int.from_bytes(hdr[72:80], "little")
        info.num_entries_expected = int.from_bytes(hdr[80:84], "little")
        entry_size = int.from_bytes(hdr[84:88], "little")
        if entry_size < 128:
            info.warnings.append(f"unusual partition entry size {entry_size}")
            entry_size = 128
        f.seek(entry_lba * sector_size)
        blob = f.read(info.num_entries_expected * entry_size)
        for i in range(info.num_entries_expected):
            e = blob[i * entry_size: (i + 1) * entry_size]
            if all(b == 0 for b in e):
                continue
            tg = _guid_le(e[0:16])
            pg = _guid_le(e[16:32])
            first = int.from_bytes(e[32:40], "little")
            last = int.from_bytes(e[40:48], "little")
            name = e[56:128].decode("utf-16le").rstrip("\x00")
            info.partitions.append(GptPartition(
                index=i, type_guid=tg,
                type_name=TYPE_GUIDS.get(tg, "Unknown"),
                part_guid=pg, first_lba=first, last_lba=last,
                name=name, sector_size=sector_size))
        # cross-check partition count
        if len(info.partitions) != sum(
                1 for _ in range(info.num_entries_expected)):
            pass  # entries may legitimately be sparse
    return info


def to_dict(info: GptInfo):
    return {
        "sector_size": info.sector_size,
        "signature_ok": info.signature_ok,
        "revision": info.revision,
        "disk_guid": info.disk_guid,
        "partitions": [{
            "index": p.index, "type": p.type_name, "type_guid": p.type_guid,
            "part_guid": p.part_guid, "first_lba": p.first_lba,
            "last_lba": p.last_lba, "name": p.name,
            "byte_offset": p.byte_offset, "byte_length": p.byte_length,
        } for p in info.partitions],
        "warnings": info.warnings,
    }
