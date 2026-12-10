"""Keyword search and hash-set (NSRL-style) screening over a disk image.

Course reference: FileSystem.pptx — NSRL hash libraries ("known files"
filtering) and keyword search as core forensic functionality.
"""

import hashlib
import re


def keyword_search(image_path, keyword, encoding="utf-8", window=64):
    """Search the raw image for `keyword` in the given encoding.

    Returns hits as dicts with byte offset, a hex-dump window of context,
    and the cluster number assuming 512-byte sectors.
    """
    with open(image_path, "rb") as f:
        blob = f.read()
    needle = keyword.encode(encoding)
    hits = []
    start = 0
    while True:
        i = blob.find(needle, start)
        if i < 0:
            break
        ctx = blob[max(0, i - window): i + len(needle) + window]
        hits.append({
            "offset": i,
            "sector": i // 512,
            "cluster_512": i // 512,
            "context_hex": ctx.hex(),
            "context_ascii": "".join(
                chr(b) if 32 <= b < 127 else "." for b in ctx),
        })
        start = i + 1
    return hits


def utf16_keyword_search(image_path, keyword, window=64):
    """Search for UTF-16LE encoded keyword (typical Windows text)."""
    return keyword_search(image_path, keyword, encoding="utf-16le", window=window)


def load_hashset(path):
    """Load a hash set file: one MD5 hex per line, '#' comments ignored.

    Mimics the NSRL RDS idea: a reference set of known-file hashes so an
    investigator can quickly filter out standard OS files (or flag known
    contraband). Case-insensitive comparison.
    """
    known = set()
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip().lower()
            if line and not line.startswith("#"):
                known.add(line)
    return known


def hash_scan(image_path, hashset, regions=None, hash_algo="md5"):
    """Screen regions of the image against a reference hash set (the NSRL
    RDS idea: quickly decide known-file / unknown / known-bad).

    regions : list of (byte_offset, length) to screen — e.g. carved files
              or cluster runs. If None, every contiguous run of non-zero
              512-byte clusters is screened as a light-weight proxy for
              allocated files.
    """
    hfunc = getattr(hashlib, hash_algo)
    hits = []
    with open(image_path, "rb") as f:
        blob = f.read()
    if regions is None:
        regions = []
        sector_size = 512
        zero = b"\x00" * sector_size
        i, n = 0, len(blob) // sector_size
        while i < n:
            if blob[i * sector_size:(i + 1) * sector_size] == zero:
                i += 1
                continue
            j = i
            while j < n and blob[j * sector_size:(j + 1) * sector_size] != zero:
                j += 1
            regions.append((i * sector_size, (j - i) * sector_size))
            i = j
    for off, size in regions:
        h = hfunc(blob[off:off + size]).hexdigest()
        hits.append({
            "hash": h, "algo": hash_algo,
            "start_offset": off, "size_bytes": size,
            "in_hashset": h in hashset,
            "verdict": ("known" if h in hashset else "unknown"),
        })
    return hits


def hash_blob(data, algo="md5"):
    return getattr(hashlib, algo)(data).hexdigest()


def regex_search(image_path, pattern, max_hits=100):
    """Search raw image bytes for a compiled-style regex (ASCII)."""
    with open(image_path, "rb") as f:
        blob = f.read()
    rx = re.compile(pattern.encode("ascii", "ignore"), re.DOTALL)
    hits = []
    for m in rx.finditer(blob):
        hits.append({"offset": m.start(), "match": m.group(0)[:200]})
        if len(hits) >= max_hits:
            break
    return hits
