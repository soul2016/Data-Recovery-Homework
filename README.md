# dftoolkit — Educational Digital Forensics Toolkit

A command-line digital forensics toolkit whose functional coverage is derived
from the course content (digital forensics): volume/file-system analysis,
file carving, orphaned JPEG fragment decoding, and image forgery detection.

## Modules

| Module | Course topic | What it does |
|--------|--------------|--------------|
| `dftoolkit.fsanalysis` | FileSystem.pptx | MBR / GPT volume parsing, FAT32 (BPB, FAT chains, FDT, deleted-file recovery, free-cluster accounting), NTFS $MFT records (attributes, data runs, MACE timestamps, timestomping detection), keyword / UTF-16 search, NSRL-style hash-set screening |
| `dftoolkit.carving` | FileCarving.pptx | Multi-type header/footer signature carving (jpg/png/gif/pdf/zip) and Bi-fragmentation Gap Carving (BGC) with a multi-level JPEG object validator (marker walk → bit-precise entropy validation → PIL decode → continuity score) |
| `dftoolkit.orphanjpeg` | Carving Orphaned JPEG File Fragments.pptx | Huffman self-synchronisation scan with invalid-codeword detection; decodes DC coefficients of header-less fragments and renders a low-resolution preview |
| `dftoolkit.imgforensics` | Image Forgery Detection 2026.pptx | Copy-move forgery detection (block features + lexicographic matching + offset voting), JPEG/EXIF header authentication (IFD walkthrough, thumbnail consistency, quantization-table camera signature, blockiness indicator), Error Level Analysis (ELA) |

## Installation

```bash
pip install pillow numpy
# run from the repository root
python -m dftoolkit --help
```

## Usage examples

```bash
# Volume analysis (mmls equivalent)
python -m dftoolkit disk info tests/datasets/gpt_disk.img

# FAT32 analysis + deleted-file recovery (fls / icat equivalents)
python -m dftoolkit disk fat32 tests/datasets/fs_fat32.img --recover out/

# NTFS $MFT analysis incl. timestomping detection
python -m dftoolkit disk ntfs tests/datasets/mft_records.bin

# Keyword + hash-set (NSRL-style) search
python -m dftoolkit disk search tests/datasets/fs_fat32.img --keyword EVIDENCE

# Signature carving (Foremost-style)
python -m dftoolkit carve scan tests/datasets/carve_image.raw --out carved/

# Bi-fragmentation gap carving experiment
python -m dftoolkit carve bgc tests/datasets/carve_image.raw --manifest tests/datasets/carve_manifest.json --out bgc_out/

# Orphaned JPEG fragment -> DC preview
python -m dftoolkit jpeg orphan tests/datasets/orphan_fragment.bin --offset 0 --size 6102 --ref tests/datasets/ref.jpg --out preview.png

# Image forensics
python -m dftoolkit image cmfd tests/datasets/copymove_tampered.jpg --out mask.png
python -m dftoolkit image exif tests/datasets/exif_clean.jpg
python -m dftoolkit image ela tests/datasets/spliced.jpg --out ela.png
```

Every subcommand prints a machine-readable JSON report.

## Tests and benchmarks

```bash
python tests/build_datasets.py     # regenerate synthetic forensic datasets
python tests/run_all.py            # correctness suite + performance benchmark
```

All datasets are synthetic (built locally with PIL) so no third-party
evidence or network access is required. `results/results.json` aggregates
pass/fail status and timings for every module.

## Repository layout

```
dftoolkit/            toolkit package (one subpackage per course topic)
tests/                dataset builder + correctness/benchmark suite
results/              aggregated test & benchmark results (JSON)
```
