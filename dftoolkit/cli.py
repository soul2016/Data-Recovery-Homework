"""dftoolkit command-line interface.

Subcommands (argparse):
  disk info      — MBR / GPT volume analysis (mmls equivalent)
  disk fat32     — FAT32 BPB/FAT/FDT analysis + deleted-file recovery
  disk ntfs      — NTFS $MFT record analysis + timestomping detection
  disk search    — keyword / UTF-16 / hash-set (NSRL-style) search
  carve scan     — multi-type header/footer signature carving
  carve bgc      — bi-fragmentation gap carving experiment
  jpeg orphan    — decode an orphaned JPEG fragment into a DC preview
  image cmfd     — copy-move forgery detection
  image exif     — JPEG/EXIF header authentication
  image ela      — error level analysis

All subcommands print a JSON report to stdout (machine-readable, easy to
paste into the course report).
"""

import argparse
import json
import sys

from .fsanalysis import mbr as _mbr, gpt as _gpt, fat32 as _fat32, \
    ntfs_mft as _ntfs, search as _search
from .carving import scanner as _scan, bgc as _bgc
from .orphanjpeg import sync as _sync, dccanvas as _dcc
from .imgforensics import cmfd as _cmfd, exif_auth as _exif, ela as _ela


def _emit(obj):
    print(json.dumps(obj, indent=2, ensure_ascii=False, default=str))


# ---------------------------------------------------------------- disk ----

def cmd_disk_info(args):
    out = {"image": args.image}
    mi = _mbr.parse_mbr(args.image, sector_size=args.sector_size)
    out["mbr"] = _mbr.to_dict(mi)
    if any(p.ptype == 0xEE for p in mi.partitions):
        gi = _gpt.parse_gpt(args.image, sector_size=args.sector_size)
        out["gpt"] = _gpt.to_dict(gi)
    _emit(out)


def cmd_disk_fat32(args):
    boot = _fat32.parse_boot(args.image, offset=args.offset)
    fat = _fat32.read_fat(args.image, boot, args.offset)
    entries, _chain = _fat32.list_root(args.image, boot, args.offset, fat)
    stats = _fat32.fat_stats(fat, boot.total_clusters)
    deleted = []
    if args.recover:
        deleted = _fat32.recover_deleted(args.image, boot, args.offset, fat,
                                         out_dir=args.recover)
    _emit(_fat32.to_dict(boot, stats, entries, deleted))


def cmd_disk_ntfs(args):
    recs = _ntfs.parse_mft_stream(args.image, offset=args.offset,
                                  length=args.length,
                                  record_size=args.record_size)
    _emit({
        "image": args.image,
        "offset": args.offset,
        "records": len(recs),
        "entries": [_ntfs.to_dict(r) for r in recs],
    })


def cmd_disk_search(args):
    out = {"image": args.image, "hits": []}
    if args.keyword:
        enc = "utf-16le" if args.utf16 else "utf-8"
        out["hits"] = _search.keyword_search(args.image, args.keyword,
                                             encoding=enc)
    if args.hashset:
        known = _search.load_hashset(args.hashset)
        out["hash_hits"] = _search.hash_scan(args.image, known)
        out["hashset_size"] = len(known)
    out["hit_count"] = len(out["hits"])
    _emit(out)


# --------------------------------------------------------------- carve ----

def cmd_carve_scan(args):
    report = _scan.carve_scan(args.image, types=args.types)
    saved = _scan.write_carved(report, args.out) if args.out else []
    s = report.summary()
    s["saved_files"] = saved
    s["objects_detail"] = [{
        "type": o.ftype, "start": o.start_offset, "end": o.end_offset,
        "size": len(o.data), "valid": o.valid, "note": o.note,
    } for o in report.objects]
    _emit(s)


def cmd_carve_bgc(args):
    result = _bgc.run_pipeline(args.image, args.manifest, g_max=args.g_max)
    if args.out:
        import os
        os.makedirs(args.out, exist_ok=True)
        with open(args.image, "rb") as f:
            raw = f.read()
        cs = args.cluster_size
        clusters = [raw[i:i + cs] for i in range(0, len(raw), cs)]
        v = _bgc.JpegValidator()
        for n, r in enumerate(_bgc.bgc_carve(clusters, v, g_max=args.g_max)):
            if r.recovered:
                p = os.path.join(args.out, f"bgc_{n:02d}.jpg")
                with open(p, "wb") as g:
                    g.write(r.recovered)
    _emit(result)


# ----------------------------------------------------------- jpeg orphan ----

def cmd_jpeg_orphan(args):
    with open(args.image, "rb") as f:
        f.seek(args.offset)
        frag = f.read(args.size)
    with open(args.ref, "rb") as f:
        refdata = f.read()
    ref = _sync.parse_reference(refdata)
    cleaned = _sync.clean_entropy(frag)
    runs = _sync.find_fragments(cleaned, ref, min_blocks=args.min_blocks)
    best = runs[0] if runs else None
    out = {
        "fragment": {"offset": args.offset, "size": args.size},
        "reference_dims": [ref.width, ref.height],
        "entropy_bytes": len(cleaned),
        "runs_found": len(runs),
        "runs": [{k: v for k, v in r.items() if k != "triples"}
                 for r in runs[:10]],
    }
    if best and args.out:
        info = _dcc.render_dc_preview(best["triples"], ref, args.out,
                                      scale=args.scale)
        out["preview"] = info
    _emit(out)


# ------------------------------------------------------------ image forgery ----

def cmd_image_cmfd(args):
    _emit(_cmfd.detect_copy_move(args.image, block=args.block, step=args.step,
                                 out_mask=args.out))


def cmd_image_exif(args):
    _emit(_exif.authenticate(args.image))


def cmd_image_ela(args):
    _emit(_ela.run_ela(args.image, out_map=args.out, quality=args.quality))


# ---------------------------------------------------------------- main ----

def build_parser():
    p = argparse.ArgumentParser(prog="dftoolkit",
                                description="Educational digital forensics toolkit")
    sub = p.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("disk")
    dsub = d.add_subparsers(dest="sub", required=True)

    di = dsub.add_parser("info")
    di.add_argument("image")
    di.add_argument("--sector-size", type=int, default=512)
    di.set_defaults(func=cmd_disk_info)

    df = dsub.add_parser("fat32")
    df.add_argument("image")
    df.add_argument("--offset", type=lambda x: int(x, 0), default=0,
                    help="partition byte offset (0x prefix allowed)")
    df.add_argument("--recover", help="directory to write recovered files")
    df.set_defaults(func=cmd_disk_fat32)

    dn = dsub.add_parser("ntfs")
    dn.add_argument("image")
    dn.add_argument("--offset", type=lambda x: int(x, 0), default=0)
    dn.add_argument("--length", type=int, default=None)
    dn.add_argument("--record-size", type=int, default=1024)
    dn.set_defaults(func=cmd_disk_ntfs)

    ds = dsub.add_parser("search")
    ds.add_argument("image")
    ds.add_argument("--keyword")
    ds.add_argument("--utf16", action="store_true")
    ds.add_argument("--hashset", help="NSRL-style hash list (one MD5/line)")
    ds.set_defaults(func=cmd_disk_search)

    c = sub.add_parser("carve")
    csub = c.add_subparsers(dest="sub", required=True)

    cs = csub.add_parser("scan")
    cs.add_argument("image")
    cs.add_argument("--types", help="comma list: jpg,png,gif,pdf,zip")
    cs.add_argument("--out", help="directory for carved files")
    cs.set_defaults(func=cmd_carve_scan)

    cb = csub.add_parser("bgc")
    cb.add_argument("image")
    cb.add_argument("--manifest", required=True)
    cb.add_argument("--out")
    cb.add_argument("--g-max", type=int, default=10)
    cb.add_argument("--cluster-size", type=int, default=512)
    cb.set_defaults(func=cmd_carve_bgc)

    j = sub.add_parser("jpeg")
    jsub = j.add_subparsers(dest="sub", required=True)

    jo = jsub.add_parser("orphan")
    jo.add_argument("image")
    jo.add_argument("--offset", type=lambda x: int(x, 0), required=True)
    jo.add_argument("--size", type=int, required=True)
    jo.add_argument("--ref", required=True, help="reference JPEG (for DHT/SOF)")
    jo.add_argument("--out", help="preview PNG path")
    jo.add_argument("--min-blocks", type=int, default=4)
    jo.add_argument("--scale", type=int, default=2)
    jo.set_defaults(func=cmd_jpeg_orphan)

    im = sub.add_parser("image")
    isub = im.add_subparsers(dest="sub", required=True)

    ic = isub.add_parser("cmfd")
    ic.add_argument("image")
    ic.add_argument("--block", type=int, default=16)
    ic.add_argument("--step", type=int, default=4)
    ic.add_argument("--out", help="tamper mask PNG")
    ic.set_defaults(func=cmd_image_cmfd)

    ie = isub.add_parser("exif")
    ie.add_argument("image")
    ie.set_defaults(func=cmd_image_exif)

    il = isub.add_parser("ela")
    il.add_argument("image")
    il.add_argument("--out", help="ELA map PNG")
    il.add_argument("--quality", type=int, default=90)
    il.set_defaults(func=cmd_image_ela)

    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        args.func(args)
    except Exception as e:
        print(json.dumps({"error": f"{type(e).__name__}: {e}"}), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
