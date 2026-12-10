"""Low-level helpers shared by all modules: image I/O and hex dumps."""

import os


def read_range(f, offset, size):
    """Read `size` bytes at absolute byte `offset` from an open file object."""
    f.seek(offset)
    data = f.read(size)
    if len(data) != size:
        raise IOError(f"short read at offset {offset}: {len(data)} of {size} bytes")
    return data


def hexdump(data, base=0, width=16):
    """Classic forensic hex dump of `data` (bytes) -> list of text lines."""
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        hexs = " ".join(f"{b:02X}" for b in chunk)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{base + i:08X}  {hexs:<{width*3}}  {text}")
    return lines


def image_size(path):
    return os.path.getsize(path)


def iter_clusters(f, cluster_size, start_cluster, count):
    """Yield cluster data for clusters start_cluster .. start_cluster+count-1.

    Cluster numbering follows the filesystem convention: cluster 2 is the
    first data cluster (FAT32). The caller is responsible for that mapping;
    this helper only works on raw cluster indexes relative to data start.
    """
    f.seek(start_cluster * cluster_size)
    for _ in range(count):
        d = f.read(cluster_size)
        if len(d) < cluster_size:
            d = d.ljust(cluster_size, b"\x00")
        yield d
