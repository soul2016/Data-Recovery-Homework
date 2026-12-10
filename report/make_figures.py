"""Generate report figures: architecture diagram + annotated forensic outputs."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
DS = os.path.join(ROOT, "tests", "datasets")
OUT = os.path.join(HERE, "figs")
os.makedirs(OUT, exist_ok=True)

from PIL import Image, ImageDraw, ImageFont

FONT = "arial.ttf"


def font(sz):
    try:
        return ImageFont.truetype(FONT, sz)
    except Exception:
        return ImageFont.load_default()


def architecture():
    W, H = 1400, 860
    img = Image.new("RGB", (W, H), (250, 250, 250))
    d = ImageDraw.Draw(img)

    def box(x, y, w, h, title, lines, fill=(255, 255, 255), border=(60, 60, 120)):
        d.rectangle([x, y, x + w, y + h], fill=fill, outline=border, width=2)
        d.text((x + 12, y + 8), title, font=font(20), fill=(20, 20, 60))
        yy = y + 40
        for ln in lines:
            d.text((x + 16, yy), ln, font=font(15), fill=(60, 60, 60))
            yy += 22

    # CLI layer
    box(420, 30, 560, 70, "dftoolkit CLI (argparse subcommands)",
        ["disk | carve | jpeg | image  ->  JSON reports"])

    # four module boxes
    box(40, 180, 300, 200, "1 fsanalysis", [
        "MBR / GPT volume parsing",
        "FAT32: BPB, FAT chain, FDT,",
        "  deleted recovery (0xE5)",
        "NTFS $MFT: attrs, data runs,",
        "  MACE + timestomping",
        "keyword / UTF-16 / hash-set search"])

    box(370, 180, 300, 200, "2 carving", [
        "signature scan (jpg/png/gif/",
        "  pdf/zip) Foremost-style",
        "BGC: gap carving + object",
        "  validation pyramid",
        "  L1 marker walk",
        "  L1.5 bit-precise entropy check",
        "  L2 PIL decode + continuity"])

    box(700, 180, 300, 200, "3 orphanjpeg", [
        "reference JPEG -> DHT/SOF/SOS",
        "Huffman self-sync bit scan",
        "invalid-codeword detection",
        "DC-only decode of orphan",
        "  fragments -> preview render"])

    box(1030, 180, 330, 200, "4 imgforensics", [
        "CMFD: block features, lex sort,",
        "  offset voting, tamper mask",
        "EXIF auth: IFD walk, thumbnail",
        "  check, quant-table signature",
        "ELA: recompress @Q90, error map"])

    # utils layer
    box(420, 430, 560, 80, "utils", [
        "cluster I/O, hexdump, FILETIME /",
        "FAT timestamp conversion"])

    # datasets / tests
    box(40, 560, 420, 130, "tests/build_datasets.py", [
        "synthetic raw images: carved +",
        "fragmented JPEGs, FAT32 volume",
        "with deleted file, NTFS MFT",
        "(timestomping case), orphan",
        "entropy fragment, forged images"])

    box(490, 560, 420, 130, "tests/run_all.py", [
        "11 correctness cases + 5",
        "benchmarks -> results/results.json"])

    box(940, 560, 420, 130, "results + report", [
        "results.json, figures,",
        "carved files, recovered files,",
        "orphan preview, tamper mask,",
        "ELA map"])

    # arrows
    def arrow(x1, y1, x2, y2):
        d.line([x1, y1, x2, y2], fill=(120, 40, 40), width=3)
        d.polygon([(x2, y2), (x2 - 7, y2 - 10), (x2 + 7, y2 - 10)],
                  fill=(120, 40, 40))

    arrow(700, 100, 190, 180)
    arrow(700, 100, 520, 180)
    arrow(700, 100, 850, 180)
    arrow(700, 100, 1195, 180)
    arrow(190, 380, 500, 430)
    arrow(520, 380, 600, 430)
    arrow(850, 380, 760, 430)
    arrow(1195, 380, 940, 430)
    arrow(250, 560, 450, 510)
    arrow(700, 560, 700, 510)
    arrow(1150, 560, 950, 510)

    img.save(os.path.join(OUT, "architecture.png"))
    print("architecture.png")


def cmfd_overlay():
    orig = Image.open(os.path.join(DS, "copymove_tampered.jpg")).convert("RGB")
    mask = Image.open(os.path.join(DS, "output", "cmfd_mask.png")).convert("L")
    import numpy as np
    base = np.asarray(orig).copy()
    m = np.asarray(mask) > 0
    base[m] = (base[m] * 0.45 + np.array([255, 40, 40]) * 0.55).astype(np.uint8)
    Image.fromarray(base).save(os.path.join(OUT, "cmfd_overlay.png"))
    print("cmfd_overlay.png")


def copy_figures():
    pairs = [
        ("output/orphan_preview.png", "orphan_preview.png"),
        ("output/ela_map.png", "ela_map.png"),
        ("copymove_tampered.jpg", "copymove_tampered.jpg"),
        ("spliced.jpg", "spliced.jpg"),
        ("output/fat32_recovered/recovered__ECRET.JPG", "recovered_secret.jpg"),
    ]
    for src, dst in pairs:
        img = Image.open(os.path.join(DS, src))
        img.save(os.path.join(OUT, dst))
        print(dst, img.size)


if __name__ == "__main__":
    architecture()
    cmfd_overlay()
    copy_figures()
