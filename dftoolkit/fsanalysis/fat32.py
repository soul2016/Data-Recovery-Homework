"""FAT32 analysis: BPB parsing, FAT chain walking, FDT directory entries,
deleted-entry recovery (0xE5) and free-cluster accounting via the FAT.

Course reference: FileSystem.pptx — FAT32 structure (DBR/BPB, FAT, FDT),
the "five categories of data", deleted-file recovery and TSK equivalents
(fsstat / fls / icat style functionality).

Design notes
  * The parser works on a *partition image* (i.e. starting at the DBR/VBR).
    Use `offset=` when analysing a whole-disk image containing partitions.
  * Deleted directory entries keep most of their metadata but the leading
    name byte is 0xE5 and the FAT chain has been zeroed by the OS; recovery
    therefore assumes the (classic, first-available-allocation) contiguous
    run starting at the recorded first cluster — a documented heuristic.
"""

import struct
from dataclasses import dataclass, field

from ..utils.timeconv import fat_datetime_to_dt

EOC_MIN = 0x0FFFFFF8
BAD_CLUSTER = 0x0FFFFFF7
ATTR_LFN = 0x0F
ATTR_MASK = 0x3F


@dataclass
class Fat32Boot:
    sector_size: int
    sectors_per_cluster: int
    reserved_sectors: int
    num_fats: int
    fat_size_sectors: int
    total_sectors: int
    root_cluster: int
    volume_label: str = ""

    @property
    def cluster_size(self):
        return self.sector_size * self.sectors_per_cluster

    @property
    def first_data_sector(self):
        return self.reserved_sectors + self.num_fats * self.fat_size_sectors

    @property
    def data_sectors(self):
        return self.total_sectors - self.first_data_sector

    @property
    def total_clusters(self):
        return self.data_sectors // self.sectors_per_cluster


@dataclass
class DirEntry:
    name: str
    short_name: str
    attr: int
    is_dir: bool
    is_deleted: bool
    is_volume_label: bool
    first_cluster: int
    size: int
    created: object = None
    modified: object = None
    accessed: object = None
    lfn: bool = False
    cluster_offset_in_dir: int = -1   # diagnostic: position of entry


@dataclass
class Fat32File:
    entry: DirEntry
    chain: list = field(default_factory=list)   # cluster numbers
    recovered_contiguous: bool = False          # True when chain rebuilt heuristically


def parse_boot(image_path, offset=0):
    with open(image_path, "rb") as f:
        f.seek(offset)
        dbr = f.read(512)
    if len(dbr) < 512 or dbr[510:512] != b"\x55\xAA":
        raise ValueError(f"no 0x55AA signature at offset {offset}+510 (not a FAT DBR?)")
    b = Fat32Boot(
        sector_size=struct.unpack("<H", dbr[11:13])[0],
        sectors_per_cluster=dbr[13],
        reserved_sectors=struct.unpack("<H", dbr[14:16])[0],
        num_fats=dbr[16],
        fat_size_sectors=struct.unpack("<I", dbr[36:40])[0],
        total_sectors=struct.unpack("<I", dbr[32:36])[0] or
                      struct.unpack("<H", dbr[19:21])[0],
        root_cluster=struct.unpack("<I", dbr[44:48])[0],
        volume_label=dbr[71:82].decode("ascii", "replace").strip(),
    )
    if b.sectors_per_cluster == 0 or b.cluster_size > 128 * 1024:
        raise ValueError("implausible BPB values — not a FAT32 volume")
    return b


def read_fat(image_path, boot, offset=0):
    """Read the first FAT into a list of 32-bit entries (0x0FFFFFFF masked)."""
    fat_start = offset + boot.reserved_sectors * boot.sector_size
    fat_len = boot.fat_size_sectors * boot.sector_size
    entries = []
    with open(image_path, "rb") as f:
        f.seek(fat_start)
        blob = f.read(fat_len)
    for i in range(0, len(blob) - 3, 4):
        entries.append(int.from_bytes(blob[i:i + 4], "little") & 0x0FFFFFFF)
    return entries


def cluster_offset(boot, offset, cluster):
    """Absolute byte offset of a cluster's data."""
    if cluster < 2:
        raise ValueError("cluster numbers start at 2")
    return offset + (boot.first_data_sector + (cluster - 2) * boot.sectors_per_cluster) * boot.sector_size


def walk_chain(fat, start):
    """Follow the FAT chain from `start` until EOC. Guards against loops."""
    chain = []
    seen = set()
    c = start
    while 2 <= c < len(fat) and c not in seen:
        seen.add(c)
        chain.append(c)
        c = fat[c]
        if c >= EOC_MIN:
            break
        if c == BAD_CLUSTER:
            break
    return chain


def _parse_short_name(e):
    base = e[0:8].decode("ascii", "replace").rstrip()
    ext = e[8:11].decode("ascii", "replace").rstrip()
    return base + ("." + ext if ext else "")


def parse_dir_cluster(data):
    """Parse the 32-byte FDT entries of one directory cluster/sector block."""
    out = []
    lfn_parts = {}
    for i in range(0, len(data) - 31, 32):
        e = data[i:i + 32]
        first = e[0]
        if first == 0x00:
            break                          # end-of-directory marker
        attr = e[11]
        if attr == ATTR_LFN:
            # long file name part: seq byte, 13 UTF-16 chars
            seq = first & 0x3F
            chars = e[1:11] + e[14:26] + e[28:32]
            lfn_parts[seq] = chars.decode("utf-16le", "ignore")
            continue
        if first == 0xE5:
            name = _recovered_name(e)
            deleted = True
        else:
            name = _parse_short_name(e)
            deleted = False
        clus = int.from_bytes(e[26:28], "little") | \
               (int.from_bytes(e[20:22], "little") << 16)
        size = int.from_bytes(e[28:32], "little")
        is_label = bool(attr & 0x08) and not (attr & 0x10)
        out.append(DirEntry(
            name=name, short_name=name,
            attr=attr, is_dir=bool(attr & 0x10), is_deleted=deleted,
            is_volume_label=is_label, first_cluster=clus, size=size,
            created=fat_datetime_to_dt(
                int.from_bytes(e[24:26], "little"), int.from_bytes(e[22:24], "little")),
            modified=fat_datetime_to_dt(
                int.from_bytes(e[16:18], "little"), int.from_bytes(e[14:16], "little")),
            accessed=fat_datetime_to_dt(int.from_bytes(e[18:20], "little"), 0),
            lfn=bool(lfn_parts), cluster_offset_in_dir=i))
    # assemble LFN (entries are stored in reverse sequence order)
    if lfn_parts:
        long_name = "".join(lfn_parts[k] for k in sorted(lfn_parts))
        long_name = long_name.split("\x00")[0]
        if out:
            out[-1].name = long_name or out[-1].name
            out[-1].lfn = True
    return out


def _recovered_name(e):
    """Reconstruct an 8.3 name of a deleted entry: 0xE5 -> '?'."""
    base = "".join(chr(b) if 32 <= b < 127 else "?" for b in e[1:8]).rstrip()
    ext = e[8:11].decode("ascii", "replace").rstrip()
    return "?" + base + ("." + ext if ext else "")


def list_root(image_path, boot, offset=0, fat=None):
    """Enumerate the root directory (FAT32: root is a cluster chain)."""
    if fat is None:
        fat = read_fat(image_path, boot, offset)
    entries = []
    chain = walk_chain(fat, boot.root_cluster)
    with open(image_path, "rb") as f:
        for c in chain:
            f.seek(cluster_offset(boot, offset, c))
            data = f.read(boot.cluster_size)
            entries.extend(parse_dir_cluster(data))
    return entries, chain


def recover_deleted(image_path, boot, offset=0, fat=None, out_dir=None,
                    write_files=True):
    """Recover every deleted (0xE5) entry in the root directory.

    The OS clears the FAT chain, so we assume the file occupied the
    contiguous run of clusters starting at its recorded first cluster
    (first-available allocation policy — valid for our synthetic datasets
    and a well-known heuristic in real tools).
    Returns list of Fat32File with recovered=True and materialises files.
    """
    import os
    if fat is None:
        fat = read_fat(image_path, boot, offset)
    entries, _ = list_root(image_path, boot, offset, fat)
    results = []
    for ent in entries:
        if not ent.is_deleted or ent.is_volume_label:
            continue
        n_clusters = max(1, -(-ent.size // boot.cluster_size)) if ent.size else 1
        chain = list(range(ent.first_cluster, ent.first_cluster + n_clusters))
        fx = Fat32File(entry=ent, chain=chain, recovered_contiguous=True)
        if not ent.is_dir and write_files and out_dir:
            os.makedirs(out_dir, exist_ok=True)
            data = b""
            with open(image_path, "rb") as f:
                for c in chain:
                    f.seek(cluster_offset(boot, offset, c))
                    data += f.read(boot.cluster_size)
            data = data[:ent.size] if ent.size else data
            safe = ent.name.replace("?", "_").replace("/", "_")
            with open(os.path.join(out_dir, f"recovered_{safe}"), "wb") as g:
                g.write(data)
        results.append(fx)
    return results


def fat_stats(fat, total_clusters):
    """Free/used cluster accounting (the $Bitmap analogue on FAT32)."""
    free = 0
    used = 0
    for v in fat[2:2 + total_clusters]:
        if v == 0:
            free += 1
        else:
            used += 1
    return {"free_clusters": free, "used_clusters": used,
            "total_clusters": total_clusters}


def to_dict(boot, stats, entries, deleted=None):
    return {
        "bpb": {
            "sector_size": boot.sector_size,
            "sectors_per_cluster": boot.sectors_per_cluster,
            "cluster_size": boot.cluster_size,
            "reserved_sectors": boot.reserved_sectors,
            "num_fats": boot.num_fats,
            "fat_size_sectors": boot.fat_size_sectors,
            "total_sectors": boot.total_sectors,
            "root_cluster": boot.root_cluster,
            "volume_label": boot.volume_label,
        },
        "fat": stats,
        "root_entries": [{
            "name": e.name, "attr": f"{e.attr:02X}", "dir": e.is_dir,
            "deleted": e.is_deleted, "lfn": e.lfn,
            "first_cluster": e.first_cluster, "size": e.size,
            "created": str(e.created), "modified": str(e.modified),
        } for e in entries],
        "deleted_recoveries": [{
            "name": fx.entry.name, "first_cluster": fx.entry.first_cluster,
            "size": fx.entry.size, "chain_len": len(fx.chain),
        } for fx in (deleted or [])],
    }
