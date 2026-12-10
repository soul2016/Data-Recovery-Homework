"""MBR (master boot record) partition table parsing.

Course reference: FileSystem.pptx — "五类数据" and TSK-style volume analysis
(mmls equivalent).

Layout: 446 bytes of boot code, 4 partition entries of 16 bytes at 446..509,
signature 0x55AA at 510..511.
"""

from dataclasses import dataclass, field

MBR_SIG = 0xAA55   # bytes 510..511 are 55 AA; little-endian value is 0xAA55

# Well-known partition types (subset relevant to the course)
PART_TYPES = {
    0x01: "FAT12",
    0x04: "FAT16 (<32MB)",
    0x05: "Extended",
    0x06: "FAT16",
    0x07: "NTFS/exFAT",
    0x0B: "FAT32 (CHS)",
    0x0C: "FAT32 (LBA)",
    0x0E: "FAT16 (LBA)",
    0x0F: "Extended (LBA)",
    0x82: "Linux swap",
    0x83: "Linux",
    0xEE: "GPT protective",
}


@dataclass
class MbrPartition:
    index: int
    bootable: bool
    ptype: int
    type_name: str
    lba_start: int
    num_sectors: int
    sector_size: int

    @property
    def byte_offset(self):
        return self.lba_start * self.sector_size

    @property
    def byte_length(self):
        return self.num_sectors * self.sector_size


@dataclass
class MbrInfo:
    sector_size: int
    signature_ok: bool
    disk_signature: int
    partitions: list = field(default_factory=list)
    warnings: list = field(default_factory=list)


def parse_mbr(image_path, sector_size=512):
    """Parse the MBR of a disk image. Returns MbrInfo."""
    info = MbrInfo(sector_size=sector_size, signature_ok=False, disk_signature=0)
    with open(image_path, "rb") as f:
        f.seek(0)
        sec = f.read(sector_size)
        if len(sec) < sector_size:
            info.warnings.append("image smaller than one sector")
            return info
        sig = int.from_bytes(sec[510:512], "little")
        info.signature_ok = (sig == MBR_SIG)
        if not info.signature_ok:
            info.warnings.append("MBR signature 0x55AA missing at bytes 510-511")
        info.disk_signature = int.from_bytes(sec[424:428], "little")
        for i in range(4):
            e = sec[446 + i * 16: 446 + (i + 1) * 16]
            if all(b == 0 for b in e):
                continue                       # empty entry
            bootable = e[0] == 0x80
            ptype = e[4]
            lba = int.from_bytes(e[8:12], "little")
            nsec = int.from_bytes(e[12:16], "little")
            if ptype == 0 and (lba or nsec):
                info.warnings.append(f"entry {i}: type 0 but LBA/size set")
                continue
            info.partitions.append(MbrPartition(
                index=i, bootable=bootable, ptype=ptype,
                type_name=PART_TYPES.get(ptype, f"Unknown (0x{ptype:02X})"),
                lba_start=lba, num_sectors=nsec, sector_size=sector_size))
    return info


def to_dict(info: MbrInfo):
    return {
        "sector_size": info.sector_size,
        "signature_ok": info.signature_ok,
        "disk_signature": f"{info.disk_signature:08X}",
        "partitions": [{
            "index": p.index, "bootable": p.bootable, "type": p.type_name,
            "lba_start": p.lba_start, "num_sectors": p.num_sectors,
            "byte_offset": p.byte_offset, "byte_length": p.byte_length,
        } for p in info.partitions],
        "warnings": info.warnings,
    }
