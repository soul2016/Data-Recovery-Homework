"""Run the complete dftoolkit test suite and performance benchmark.

Every module gets a correctness check on its synthetic dataset plus a timed
benchmark; the aggregated result is written to results/results.json and
mirrored to stdout. Exit code 0 only if every assertion passes.
"""

import json
import os
import sys
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import build_datasets as BD  # noqa: E402

RESULTS_DIR = os.path.join(ROOT, "results")
os.makedirs(RESULTS_DIR, exist_ok=True)

DS = BD.DS
CARVE_IMG = os.path.join(DS, "carve_image.raw")
CARVE_MAN = os.path.join(DS, "carve_manifest.json")
FAT_IMG = os.path.join(DS, "fs_fat32.img")
MFT = os.path.join(DS, "mft_records.bin")
REF = os.path.join(DS, "ref.jpg")
ORPHAN = os.path.join(DS, "orphan_fragment.bin")
CM_CLEAN = os.path.join(DS, "copymove_clean.jpg")
CM_TAMP = os.path.join(DS, "copymove_tampered.jpg")
SPLICED = os.path.join(DS, "spliced.jpg")
EXIF_CLEAN = os.path.join(DS, "exif_clean.jpg")
EXIF_STRIP = os.path.join(DS, "exif_stripped.jpg")
GPT_IMG = os.path.join(DS, "gpt_disk.img")

out_dir = os.path.join(DS, "output")
os.makedirs(out_dir, exist_ok=True)

results = {"tests": {}, "benchmarks": {}}
failures = []


def check(name, fn):
    t0 = time.perf_counter()
    try:
        detail = fn()
        results["tests"][name] = {"status": "PASS",
                                  "seconds": round(time.perf_counter() - t0, 3),
                                  "detail": detail}
        print(f"[PASS] {name}")
    except Exception as e:
        traceback.print_exc()
        results["tests"][name] = {"status": "FAIL", "error": str(e),
                                  "seconds": round(time.perf_counter() - t0, 3)}
        failures.append(name)
        print(f"[FAIL] {name}: {e}")


def bench(name, fn, unit):
    t0 = time.perf_counter()
    detail = fn()
    dt = time.perf_counter() - t0
    results["benchmarks"][name] = {"seconds": round(dt, 4), "unit": unit,
                                   "detail": detail}
    print(f"[BENCH] {name}: {dt:.3f}s")


# --------------------------------------------------------------- disk ----

def t_disk_info():
    from dftoolkit.fsanalysis import mbr, gpt
    mi = mbr.parse_mbr(GPT_IMG)
    gi = gpt.parse_gpt(GPT_IMG)
    assert mi.signature_ok, "MBR signature"
    assert any(p.ptype == 0xEE for p in mi.partitions), "protective MBR"
    assert gi.signature_ok, "GPT header"
    names = [p.name for p in gi.partitions]
    assert "EFI" in names and "DATA" in names, f"partitions {names}"
    types = [p.type_name for p in gi.partitions]
    assert "EFI System" in types and "Microsoft basic data" in types
    return {"partitions": [
        {"name": p.name, "type": p.type_name, "first_lba": p.first_lba,
         "last_lba": p.last_lba} for p in gi.partitions]}


def t_fat32():
    from dftoolkit.fsanalysis import fat32
    boot = fat32.parse_boot(FAT_IMG)
    fat = fat32.read_fat(FAT_IMG, boot)
    entries, _ = fat32.list_root(FAT_IMG, boot, 0, fat)
    names = {e.name for e in entries}
    assert "PHOTO1.JPG" in names and "NOTES.TXT" in names, names
    deleted = [e for e in entries if e.is_deleted]
    assert len(deleted) == 1 and deleted[0].name.startswith("?"), "0xE5 entry"
    stats = fat32.fat_stats(fat, boot.total_clusters)
    # deleted chain cleared -> clusters 10..13 must count as FREE
    assert stats["free_clusters"] >= 4, stats

    rec_dir = os.path.join(out_dir, "fat32_recovered")
    recs = fat32.recover_deleted(FAT_IMG, boot, 0, fat, out_dir=rec_dir)
    assert len(recs) == 1, "one deleted file recovered"
    recovered_files = os.listdir(rec_dir)
    assert len(recovered_files) == 1
    with open(os.path.join(rec_dir, recovered_files[0]), "rb") as f:
        data = f.read()
    from PIL import Image
    import io
    img = Image.open(io.BytesIO(data))
    img.load()
    assert img.size == (100, 80), f"recovered image decodes {img.size}"
    return {"root_entries": len(entries), "deleted_recovered": len(recs),
            "recovered_image_size": list(img.size), "fat": stats}


def t_ntfs():
    from dftoolkit.fsanalysis import ntfs_mft
    recs = ntfs_mft.parse_mft_stream(MFT)
    assert len(recs) == 3, f"parsed {len(recs)} records"
    assert recs[0].in_use and recs[1].in_use
    assert ntfs_mft.file_name(recs[1]) == "report.docx"
    assert not recs[1].timestomping, "clean record must not be flagged"
    assert ntfs_mft.file_name(recs[2]) == "evidence.jpg"
    assert recs[2].timestomping, "stomped record must be flagged"
    runs = ntfs_mft.to_dict(recs[0])
    assert runs["resident_data"] is True
    return {"records": len(recs),
            "timestomping_flagged": [r.record_num for r in recs
                                     if r.timestomping],
            "reason": recs[2].stomping_reason}


def t_keyword():
    from dftoolkit.fsanalysis import search
    hits = search.keyword_search(FAT_IMG, "EVIDENCE")
    assert hits, "keyword hit expected"
    assert hits[0]["offset"] > 0

    import hashlib
    blob = open(FAT_IMG, "rb").read()
    CS = 512
    data_start = (2 + 2 * 4) * CS                    # reserved + 2 FATs
    # cluster c (data) lives at data_start + (c-2)*CS
    def cluster_range(c0, c1):
        return (data_start + (c0 - 2) * CS, (c1 - c0 + 1) * CS)
    photo = cluster_range(3, 8)                      # PHOTO1.JPG
    notes = cluster_range(9, 9)                      # NOTES.TXT
    # NSRL-style hash set: contains the known NOTES.TXT only
    hfile = os.path.join(out_dir, "hashset.txt")
    h_notes = hashlib.md5(blob[notes[0]:notes[0] + notes[1]]).hexdigest()
    with open(hfile, "w") as f:
        f.write("# known files\n" + h_notes + "\n")
    hits2 = search.hash_scan(FAT_IMG, search.load_hashset(hfile),
                             regions=[photo, notes])
    verdicts = {h["verdict"] for h in hits2}
    assert "known" in verdicts and len(hits2) == 2, hits2
    known = [h for h in hits2 if h["verdict"] == "known"]
    assert known[0]["start_offset"] == notes[0], "NOTES.TXT identified"
    return {"keyword_hits": len(hits),
            "screened": [(h["start_offset"], h["verdict"]) for h in hits2]}


def t_disk_search_cli():
    """Exercise the CLI end-to-end (subprocess) on the FAT image."""
    import subprocess
    r = subprocess.run([sys.executable, "-m", "dftoolkit", "disk", "search",
                        FAT_IMG, "--keyword", "EVIDENCE"],
                       capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 0, r.stderr
    j = json.loads(r.stdout)
    assert j["hit_count"] >= 1
    return {"cli": "disk search", "hit_count": j["hit_count"]}


# --------------------------------------------------------------- carve ----

def t_carve_scan():
    from dftoolkit.carving import scanner
    report = scanner.carve_scan(CARVE_IMG, types=["jpg", "png"])
    s = report.summary()
    jpgs = [o for o in report.objects if o.ftype == "jpg" and o.valid]
    pngs = [o for o in report.objects if o.ftype == "png" and o.valid]
    assert len(jpgs) >= 2, f"contiguous JPEGs carved: {len(jpgs)}"
    assert len(pngs) >= 1, "PNG carved"
    saved = scanner.write_carved(report, os.path.join(out_dir, "carved"))
    assert len(saved) == len(report.objects)
    return s


def t_bgc():
    from dftoolkit.carving import bgc
    res = bgc.run_pipeline(CARVE_IMG, CARVE_MAN, g_max=10)
    frag = [d for d in res["bgc"]["details"]
            if d["ground_truth_type"] == "jpeg-bi-fragmented"]
    assert frag, "fragmented JPEG must be recovered by BGC"
    f = frag[0]
    assert f["exact_match"] is True, f"BGC assembly exact: {f}"
    assert f["gap_removed"] >= 1, "a gap was removed"
    # naive baseline must miss the fragmented object
    naive_frag = [d for d in res["naive"]["details"]
                  if d["ground_truth_type"] == "jpeg-bi-fragmented"]
    assert not naive_frag or not naive_frag[0]["exact_match"], \
        "naive carver cannot repair fragmentation"
    return {"bgc_recovered": res["bgc"]["recovered"],
            "bgc_exact": res["bgc"]["exact"],
            "naive_recovered": res["naive"]["recovered"],
            "naive_exact": res["naive"]["exact"],
            "gap_removed": f["gap_removed"]}


# ------------------------------------------------------------- orphan ----

def t_orphan():
    from dftoolkit.orphanjpeg import sync, dccanvas
    ref = sync.parse_reference(open(REF, "rb").read())
    frag = open(ORPHAN, "rb").read()
    cleaned = sync.clean_entropy(frag)
    runs = sync.find_fragments(cleaned, ref, min_blocks=8)
    assert runs, "at least one self-synchronised run expected"
    best = runs[0]
    assert best["n_dc"] >= 8, f"decoded DC coefficients: {best['n_dc']}"
    preview = os.path.join(out_dir, "orphan_preview.png")
    info = dccanvas.render_dc_preview(best["triples"], ref, preview)
    assert info["rendered_mcus"] > 0
    assert os.path.getsize(preview) > 0
    return {"runs": len(runs), "best_run_dc": best["n_dc"],
            "clean_end": best["clean_end"],
            "rendered_mcus": info["rendered_mcus"],
            "preview": preview}


# ---------------------------------------------------------- imgforensics ----

def t_cmfd():
    from dftoolkit.imgforensics import cmfd
    mask = os.path.join(out_dir, "cmfd_mask.png")
    r_t = cmfd.detect_copy_move(CM_TAMP, out_mask=mask)
    r_c = cmfd.detect_copy_move(CM_CLEAN)
    assert r_t["consistent_pairs"] > 0, f"tampered must yield pairs: {r_t}"
    assert os.path.getsize(mask) > 0
    return {"tampered_pairs": r_t["consistent_pairs"],
            "tampered_fraction": r_t["tampered_fraction"],
            "clean_pairs": r_c["consistent_pairs"]}


def t_exif():
    from dftoolkit.imgforensics import exif_auth
    a = exif_auth.authenticate(EXIF_CLEAN)
    assert a["checks"]["C1_exif_structure"], a
    assert a["checks"]["C2_camera_metadata"], a
    assert a["checks"]["C3_thumbnail_consistent"] is True, a
    assert a["checks"]["quant_signature"], a
    assert not a["suspicious"], a
    b = exif_auth.authenticate(EXIF_STRIP)
    assert b["suspicious"], "stripped EXIF must be flagged"
    return {"clean": {"make": a["checks"]["make"],
                      "model": a["checks"]["model"],
                      "quant_sig": a["checks"]["quant_signature"][:12] + "..."},
            "stripped_suspicious": True}


def t_ela():
    from dftoolkit.imgforensics import ela
    m = os.path.join(out_dir, "ela_map.png")
    r = ela.run_ela(SPLICED, out_map=m)
    assert r["high_error_tiles"], "spliced region should produce high-error tiles"
    assert os.path.getsize(m) > 0
    return {"mean_error": round(r["mean_error"], 2),
            "high_tiles": len(r["high_error_tiles"]),
            "first_tile": r["high_error_tiles"][0]}


# ------------------------------------------------------------- benchmarks ----

def b_carve():
    from dftoolkit.carving import scanner
    r = scanner.carve_scan(CARVE_IMG)
    return {"objects": len(r.objects)}


def b_bgc():
    from dftoolkit.carving import bgc
    res = bgc.run_pipeline(CARVE_IMG, CARVE_MAN, g_max=10)
    return {"bgc_time": res["bgc"]["time_s"],
            "fast_tests": res["bgc"]["fast_tests"],
            "strict_tests": res["bgc"]["strict_tests"]}


def b_cmfd():
    from dftoolkit.imgforensics import cmfd
    r = cmfd.detect_copy_move(CM_TAMP)
    return {"pairs": r["consistent_pairs"]}


def b_fat32():
    from dftoolkit.fsanalysis import fat32
    boot = fat32.parse_boot(FAT_IMG)
    fat32.read_fat(FAT_IMG, boot)
    fat32.list_root(FAT_IMG, boot)
    return {"image": os.path.getsize(FAT_IMG)}


def b_keyword():
    from dftoolkit.fsanalysis import search
    search.keyword_search(CARVE_IMG, "DECOY")
    return {"image_size": os.path.getsize(CARVE_IMG)}


if __name__ == "__main__":
    check("disk_info_mbr_gpt", t_disk_info)
    check("fat32_analysis_recovery", t_fat32)
    check("ntfs_mft_timestomping", t_ntfs)
    check("keyword_hash_search", t_keyword)
    check("cli_disk_search", t_disk_search_cli)
    check("carve_scan_signatures", t_carve_scan)
    check("carve_bgc_fragmented", t_bgc)
    check("orphanjpeg_fragment", t_orphan)
    check("cmfd_copy_move", t_cmfd)
    check("exif_authentication", t_exif)
    check("ela_splice_detection", t_ela)

    bench("bench_carve_scan", b_carve, "s for 100 KB image")
    bench("bench_bgc", b_bgc, "s for fragmented 100 KB image")
    bench("bench_cmfd", b_cmfd, "s for 512x512 image")
    bench("bench_fat32", b_fat32, "s for 37 KB volume")
    bench("bench_keyword", b_keyword, "s for 100 KB image")

    results["summary"] = {
        "passed": sum(1 for t in results["tests"].values() if t["status"] == "PASS"),
        "failed": len(failures),
        "total": len(results["tests"]),
    }
    path = os.path.join(RESULTS_DIR, "results.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    print(json.dumps(results["summary"]))
    print(f"results written to {path}")
    sys.exit(1 if failures else 0)
