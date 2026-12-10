"""Bi-fragmentation Gap Carving (BGC) — after Garfinkel, "Carving Contiguous
and Fragmented Files with Fast Object Validation" (DFRWS 2007), as taught in
the course (FileCarving.pptx, slides 35-41).

Two-phase design
  Phase 1  Gap Carving     : for every (header-block, footer-block) pair,
                             repeatedly remove g consecutive middle blocks
                             (g = 0 .. G_MAX) at every possible middle location
                             between the two blocks and re-assemble a candidate.
  Phase 2  Object Validation: multi-level pyramid (see validators.py), with a
                             mean-edge-difference continuity score to choose
                             between competing assemblies.
"""

import json
import time
from dataclasses import dataclass

from .validators import JpegValidator, SOI, EOI

CLUSTER_SIZE = 512


@dataclass
class CarveResult:
    recovered: bytes | None = None
    header_cluster: int | None = None
    footer_cluster: int | None = None
    gap_size: int | None = None
    gap_start: int | None = None
    time_s: float = 0.0
    fast_tests: int = 0
    rigorous_tests: int = 0
    exact_match: bool | None = None   # vs ground truth (if provided)


def find_header_clusters(clusters):
    return [i for i, c in enumerate(clusters) if c.startswith(SOI)]


def find_footer_clusters(clusters):
    return [i for i, c in enumerate(clusters) if c.endswith(EOI)]


def bgc_carve(clusters, validator: JpegValidator,
              max_span_clusters=200, g_max=10,
              ground_truth=None):
    """Bi-fragmentation Gap Carving.

    Returns a list of CarveResult (one per recovered object).
    Assumption (classic BGC): the base fragment (SOI) precedes the second
    fragment (EOI) in physical order.
    """
    headers = find_header_clusters(clusters)
    footers = find_footer_clusters(clusters)
    results = []

    # Try (header, footer) pairs in increasing span order: the simplest
    # explanation (parsimony) is preferred, so contiguous objects (g = 0,
    # short span) are carved before long-span pairs that may produce
    # structurally-valid but semantically-wrong false positives.
    pairs = [(h, f) for h in headers for f in footers
             if h < f <= h + max_span_clusters]
    pairs.sort(key=lambda p: p[1] - p[0])

    # ---- Phase 1: gap carving, collect every validated candidate ----
    candidates = []   # (score, h, f, cand_bytes, g, m, search_time)
    for h, f in pairs:
        t0 = time.perf_counter()
        got = None
        for g in range(0, g_max + 1):
            n_blocks = f - h + 1
            if n_blocks - g < 2:
                break
            for m in range(h + 1, f - g + 1):   # gap starts at cluster m
                # keep [h .. m-1]  +  [m+g .. f]
                candidate = b"".join(clusters[h:m]) + b"".join(clusters[m + g:f + 1])
                if not validator.fast_check(candidate):
                    continue
                if not validator.strict_check(candidate):
                    continue
                img = validator.decode(candidate)
                if img is None:
                    continue
                score = validator.continuity_score(img)
                got = (score if score is not None else 1e9,
                       h, f, candidate, g, m,
                       time.perf_counter() - t0)
                break       # first valid assembly for this (h, f, g)
            if got:
                break
        if got:
            candidates.append(got)

    # ---- Phase 2: object selection (continuity + overlap resolution) ----
    candidates.sort(key=lambda c: (c[0], c[2] - c[1]))
    claimed = set()
    for score, h, f, cand, g, m, ts in candidates:
        if any(c in claimed for c in range(h, f + 1)):
            continue
        claimed.update(range(h, f + 1))
        r = CarveResult(
            recovered=cand, header_cluster=h, footer_cluster=f,
            gap_size=g, gap_start=m, time_s=ts)
        if ground_truth:
            r.exact_match = any(cand.rstrip(b"\x00") == gt for gt in ground_truth)
        results.append(r)
    return results


def naive_carve(clusters, validator: JpegValidator, ground_truth=None):
    """Carve everything from each SOI block to the *nearest* following EOI
    block and keep candidates that decode. Cannot repair fragmentation —
    this is the experimental baseline (Foremost-style)."""
    headers = find_header_clusters(clusters)
    footers = find_footer_clusters(clusters)
    results = []
    claimed = set()
    for h in headers:
        fs = [f for f in footers if f > h and f not in claimed]
        if not fs:
            continue
        f = min(fs)
        claimed.add(f)
        cand = b"".join(clusters[h:f + 1])
        img = validator.decode(cand) if cand.endswith(EOI) else None
        if img is not None:
            r = CarveResult(recovered=cand, header_cluster=h, footer_cluster=f,
                            gap_size=0)
            if ground_truth:
                r.exact_match = any(cand.rstrip(b"\x00") == gt for gt in ground_truth)
            results.append(r)
    return results


# ==================================================================
# Evaluation helpers
# ==================================================================

def evaluate_against_manifest(results, manifest, cluster_size):
    """Match each recovery to the ground-truth file whose layout overlaps the
    recovered cluster range. Returns per-file records for reporting."""
    records = []
    for r in results:
        match, gt_type = None, None
        for fobj in manifest["files"]:
            for a, b in fobj["layout"]:
                if a <= (r.header_cluster or -1) <= b or \
                        a <= (r.footer_cluster or -1) <= b:
                    match, gt_type = fobj["name"], fobj["type"]
                    break
            if match:
                break
        records.append({
            "recovered_bytes": len(r.recovered) if r.recovered else 0,
            "header_cluster": r.header_cluster,
            "footer_cluster": r.footer_cluster,
            "gap_removed": r.gap_size,
            "time_s": round(r.time_s, 4),
            "exact_match": r.exact_match,
            "ground_truth_file": match,
            "ground_truth_type": gt_type,
        })
    return records


def load_ground_truth_bytes(image_path, manifest, cluster_size=CLUSTER_SIZE):
    """Extract the original file bytes of every object from the raw image,
    using the manifest layout (for exact-match scoring). Fragments are
    re-assembled in *logical* order: the fragment holding the JPEG SOI is the
    base fragment, the fragment ending with EOI is the second one."""
    with open(image_path, "rb") as fh:
        raw = fh.read()
    gts = []
    for fobj in manifest["files"]:
        frags = [raw[a * cluster_size:(b + 1) * cluster_size]
                 for a, b in fobj["layout"]]
        if len(frags) == 1:
            blob = frags[0]
        else:
            base = next(f for f in frags if f.startswith(b"\xff\xd8\xff"))
            second = next(f for f in frags if f.endswith(b"\xff\xd9"))
            blob = base + second
        gts.append(blob.rstrip(b"\x00"))
    return gts


def run_pipeline(image_path, manifest_path, g_max=10):
    """End-to-end BGC experiment: BGC vs naive baseline, JSON summary."""
    import os
    cluster_size = CLUSTER_SIZE
    with open(image_path, "rb") as fh:
        raw = fh.read()
    clusters = [raw[i:i + cluster_size] for i in range(0, len(raw), cluster_size)]
    with open(manifest_path, encoding="utf-8") as fh:
        manifest = json.load(fh)

    gts = load_ground_truth_bytes(image_path, manifest, cluster_size)

    # ---- BGC ----
    v_bgc = JpegValidator()
    t0 = time.perf_counter()
    bgc_results = bgc_carve(clusters, v_bgc, g_max=g_max, ground_truth=gts)
    bgc_time = time.perf_counter() - t0

    # ---- naive baseline ----
    v_naive = JpegValidator()
    t0 = time.perf_counter()
    naive_results = naive_carve(clusters, v_naive, ground_truth=gts)
    naive_time = time.perf_counter() - t0

    return {
        "image": os.path.basename(image_path),
        "bgc": {
            "recovered": len(bgc_results),
            "exact": sum(1 for r in bgc_results if r.exact_match),
            "time_s": round(bgc_time, 3),
            "fast_tests": v_bgc.stats.fast_tests,
            "strict_tests": v_bgc.stats.strict_tests,
            "rigorous_tests": v_bgc.stats.rigorous_tests,
            "continuity_tests": v_bgc.stats.continuity_tests,
            "details": evaluate_against_manifest(bgc_results, manifest, cluster_size),
        },
        "naive": {
            "recovered": len(naive_results),
            "exact": sum(1 for r in naive_results if r.exact_match),
            "time_s": round(naive_time, 3),
            "rigorous_tests": v_naive.stats.rigorous_tests,
            "details": evaluate_against_manifest(naive_results, manifest, cluster_size),
        },
        "ground_truth_objects": len(manifest["files"]),
    }
