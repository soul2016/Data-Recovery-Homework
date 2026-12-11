/* gen_report.js — builds the final course report DOCX (English).
 * Run: node gen_report.js  ->  dftoolkit_report.docx
 */
const fs = require("fs");
const path = require("path");
const {
  Document, Packer, Paragraph, TextRun, Table, TableRow, TableCell, ImageRun,
  AlignmentType, LevelFormat, HeadingLevel, BorderStyle, WidthType, ShadingType,
  VerticalAlign, PageBreak,
} = require("docx");

const FIGS = path.join(__dirname, "figs");
const img = (name) => fs.readFileSync(path.join(FIGS, name));

// ---------------- helpers ----------------
const P = (text, opts = {}) => new Paragraph({
  spacing: { after: 140, line: 276 },
  alignment: AlignmentType.JUSTIFIED,
  children: Array.isArray(text) ? text : [new TextRun({ text, ...opts })],
});

const B = (text, extra = {}) => new TextRun({ text, bold: true, ...extra });
const T = (text, extra = {}) => new TextRun({ text, ...extra });
const I = (text, extra = {}) => new TextRun({ text, italics: true, ...extra });

const H1 = (text) => new Paragraph({ heading: HeadingLevel.HEADING_1, children: [new TextRun(text)] });
const H2 = (text) => new Paragraph({ heading: HeadingLevel.HEADING_2, children: [new TextRun(text)] });
const H3 = (text) => new Paragraph({ heading: HeadingLevel.HEADING_3, children: [new TextRun(text)] });

const CODE = (lines) => lines.map((ln) => new Paragraph({
  spacing: { after: 0, line: 240 },
  shading: { type: ShadingType.CLEAR, fill: "F2F2F2" },
  children: [new TextRun({ text: ln, font: "Consolas", size: 17 })],
}));

const CAP = (text) => new Paragraph({
  alignment: AlignmentType.CENTER,
  spacing: { before: 60, after: 200 },
  children: [new TextRun({ text, italics: true, size: 18, color: "444444" })],
});

const FIG = (name, w, h, caption) => [
  new Paragraph({
    alignment: AlignmentType.CENTER,
    spacing: { before: 120 },
    children: [new ImageRun({ data: img(name), transformation: { width: w, height: h } })],
  }),
  CAP(caption),
];

const cell = (text, { bold = false, fill = null, width } = {}) => new TableCell({
  width: width ? { size: width, type: WidthType.PERCENTAGE } : undefined,
  shading: fill ? { type: ShadingType.CLEAR, fill } : undefined,
  margins: { top: 60, bottom: 60, left: 100, right: 100 },
  verticalAlign: VerticalAlign.CENTER,
  children: [new Paragraph({
    spacing: { after: 0 },
    children: [new TextRun({ text, bold, size: 18 })],
  })],
});

const table = (rows, widths) => new Table({
  width: { size: 100, type: WidthType.PERCENTAGE },
  borders: {
    top: { style: BorderStyle.SINGLE, size: 4, color: "888888" },
    bottom: { style: BorderStyle.SINGLE, size: 4, color: "888888" },
    left: { style: BorderStyle.SINGLE, size: 4, color: "888888" },
    right: { style: BorderStyle.SINGLE, size: 4, color: "888888" },
    insideHorizontal: { style: BorderStyle.SINGLE, size: 2, color: "BBBBBB" },
    insideVertical: { style: BorderStyle.SINGLE, size: 2, color: "BBBBBB" },
  },
  rows: rows.map((r, i) => new TableRow({
    children: r.map((c, j) => cell(c, {
      bold: i === 0,
      fill: i === 0 ? "DDE6F0" : (i % 2 === 0 ? "F7F9FB" : null),
      width: widths ? widths[j] : undefined,
    })),
  })),
});

const bullet = (children) => new Paragraph({
  numbering: { reference: "bullets", level: 0 },
  spacing: { after: 80 },
  children,
});

// ---------------- content ----------------
const children = [];

// ===== cover =====
children.push(
  new Paragraph({ spacing: { before: 2600 } }),
  new Paragraph({
    alignment: AlignmentType.CENTER,
    children: [new TextRun({ text: "Digital Forensics — Final Course Project", bold: true, size: 52 })],
  }),
  new Paragraph({
    alignment: AlignmentType.CENTER, spacing: { before: 200 },
    children: [new TextRun({ text: "dftoolkit: An Educational Digital Forensics Toolkit", size: 32 })],
  }),
  new Paragraph({
    alignment: AlignmentType.CENTER, spacing: { before: 1800 },
    children: [new TextRun({ text: "Student ID: 202521081302", size: 28 })],
  }),
  new Paragraph({
    alignment: AlignmentType.CENTER,
    children: [new TextRun({ text: "Name: 刘济铭 (Liu Jiming)", size: 28 })],
  }),
  new Paragraph({
    alignment: AlignmentType.CENTER, spacing: { before: 160 },
    children: [new TextRun({ text: "December 2026", size: 24 })],
  }),
  new Paragraph({ children: [new PageBreak()] }),
);

// ===== 1 functional analysis =====
children.push(H1("1  Functional Analysis"));

children.push(H2("1.1  Knowledge areas covered by the course"));
children.push(P("The course covered four major areas, each of which corresponds to a concrete forensic capability:"));
children.push(bullet([B("Volume and file system analysis. "), T("Structure of MBR and GPT disks, the FAT32 design (DBR/BPB, file allocation table, directory entries), the NTFS design ($MFT records, resident and non-resident attributes, data runs), the MACE timestamp model, the “five categories of data” model, and TSK-style tool functionality (mmls, fsstat, fls, icat). It also covered anti-forensic timestamp manipulation (timestomping) and how to detect it by comparing $STANDARD_INFORMATION against $FILE_NAME times.")]));
children.push(bullet([B("File carving. "), T("Structure-based recovery of files without file-system metadata: header/footer signature carving (Foremost, Scalpel) and bi-fragmentation gap carving (BGC) with fast object validation (Garfinkel, DFRWS 2007), including the observation that about 97% of second fragments follow the base fragment and roughly half of all files are fragmented in realistic corpora. Object validation ranges from cheap structural checks to full decoding plus image-continuity metrics (mean edge difference, chi-square).")]));
children.push(bullet([B("Recovery of orphaned JPEG fragments. "), T("The Uzun et al. (IEEE TIFS 2015) technique: because Huffman codes are prefix-free and self-synchronising, a decoder that starts inside an entropy stream either parses cleanly or hits an invalid codeword; decoding only the DC coefficients of a header-less fragment yields a recognisable low-resolution preview of the fragment content.")]));
children.push(bullet([B("Image forgery detection. "), T("Copy-move forgery detection by block matching (Mahdian & Saic 2007: robust features, lexicographic sorting, offset filtering), splicing detection, JPEG header authentication (EXIF IFD structure, thumbnail consistency, quantization tables as a camera signature, double-compression indicators) and error level analysis (ELA).")]));

children.push(H2("1.2  Core functions a forensic tool must provide"));
children.push(P("From these areas we derived eight core functions. Each one maps to a course topic and is implemented by one module of the toolkit:"));
children.push(table([
  ["#", "Core function", "Course basis", "Module"],
  ["F1", "Volume/partition discovery on MBR and GPT disks", "FileSystem — volume analysis, mmls", "fsanalysis.mbr / gpt"],
  ["F2", "FAT32 analysis: BPB, FAT chains, directory entries, free-cluster accounting", "FileSystem — FAT32 structure", "fsanalysis.fat32"],
  ["F3", "Recovery of deleted FAT32 entries (0xE5) with cluster-run reconstruction", "FileSystem — deleted data recovery", "fsanalysis.fat32"],
  ["F4", "NTFS $MFT parsing: attributes, data runs, MACE timestamps, timestomping detection", "FileSystem — NTFS, anti-forensics", "fsanalysis.ntfs_mft"],
  ["F5", "Keyword search (ASCII/UTF-16) and NSRL-style hash-set screening", "FileSystem — known-file filtering", "fsanalysis.search"],
  ["F6", "Signature carving of jpg/png/gif/pdf/zip objects", "FileCarving — header/footer carving", "carving.scanner"],
  ["F7", "Bi-fragmentation gap carving with multi-level JPEG validation", "FileCarving — BGC, object validation", "carving.bgc / validators"],
  ["F8", "Decoding of orphaned JPEG fragments into DC previews", "Orphaned fragments paper", "orphanjpeg"],
  ["F9", "Copy-move forgery detection with tamper mask", "Image forgery — CMFD", "imgforensics.cmfd"],
  ["F10", "JPEG/EXIF header authentication", "Image forgery — header authentication", "imgforensics.exif_auth"],
  ["F11", "Error level analysis (ELA) localisation", "Image forgery — ELA", "imgforensics.ela"],
], [6, 34, 32, 28]));

children.push(P("Functions F1–F5 form the “file system forensics” pillar, F6–F8 the “data recovery” pillar and F9–F11 the “multimedia forensics” pillar. Together they cover every analytical technique taught in the course, so the toolkit demonstrates the complete analysis chain: from a raw image, to volumes, to file-system metadata, to recovered objects, to integrity/authenticity conclusions about individual files."));

// ===== 2 requirement specification =====
children.push(H1("2  Requirement Specification"));

children.push(H2("2.1  Functional requirements"));
children.push(table([
  ["ID", "Requirement", "Acceptance criterion"],
  ["FR-1", "Parse MBR partition tables and detect GPT layouts (incl. protective MBR)", "Partition list with type, LBA range and byte offsets matches the reference layout of a synthetic GPT disk"],
  ["FR-2", "Parse a FAT32 volume: BPB, FAT, root directory; report free/used clusters", "BPB fields decoded correctly; free-cluster count equals total minus allocated"],
  ["FR-3", "Recover deleted FAT32 entries and materialise recovered file content", "A deleted 0xE5 entry is listed, its contiguous cluster run reconstructed, and the recovered bytes decode as the original image"],
  ["FR-4", "Parse NTFS $MFT records incl. update-sequence fixup and resident/non-resident attributes", "3 records parsed; attribute contents recovered at correct offsets"],
  ["FR-5", "Detect timestomping from $SI/$FN mismatch and explain the verdict", "A record whose $FN created predates $SI created is flagged with a human-readable reason; clean records are not flagged"],
  ["FR-6", "Search a raw image for ASCII/UTF-16 keywords and screen regions against an NSRL-style hash set", "All occurrences of a planted keyword are found with byte offsets; a known file is classified “known”"],
  ["FR-7", "Carve multi-type objects by header/footer signatures with per-type validation", "Contiguous JPEG/PNG objects recovered and validated; fake-header decoys rejected"],
  ["FR-8", "Reassemble a bi-fragmented JPEG by gap carving", "The fragmented object is recovered byte-exact (gap removed); the naive baseline fails on the same object"],
  ["FR-9", "Decode an orphaned JPEG entropy fragment into a DC preview", "A synchronised run of ≥ 8 DC coefficients is found and a preview PNG with > 0 rendered MCUs is produced"],
  ["FR-10", "Detect copy-move forgery and output a tamper mask", "A duplicated 80×80 patch produces consistent shift-vector votes and a non-empty mask"],
  ["FR-11", "Authenticate JPEG headers: EXIF structure, camera metadata, thumbnail consistency, quantization-table signature", "A well-formed camera JPEG passes; the same image re-saved without EXIF is flagged suspicious"],
  ["FR-12", "Localise spliced regions with ELA and emit an error map", "High-error tiles are reported around the spliced patch; the ELA map is written"],
], [8, 44, 48]));

children.push(H2("2.2  Non-functional requirements"));
children.push(bullet([B("NFR-1 Reproducibility. "), T("Every dataset is synthetic and generated by a script, so the whole evaluation can be re-run offline with a single command and no network access.")]));
children.push(bullet([B("NFR-2 Machine-readable output. "), T("Every CLI subcommand prints JSON, so results can be aggregated, diffed and pasted directly into this report.")]));
children.push(bullet([B("NFR-3 Robustness. "), T("Malformed structures must be reported as warnings, not crashes: bad magic numbers, truncated attributes, invalid codewords and decoy signatures are all handled as control flow, not exceptions.")]));
children.push(bullet([B("NFR-4 Portability. "), T("Pure Python 3 with Pillow + NumPy only; no admin rights, no external binaries.")]));
children.push(bullet([B("NFR-5 Explainability. "), T("Every verdict (timestomping, carving validation, EXIF suspicion) carries a human-readable reason, mirroring the evidentiary requirement that findings must be arguable.")]));

// ===== 3 preliminary design =====
children.push(H1("3  Preliminary Design"));

children.push(H2("3.1  Architecture"));
children.push(P("The toolkit is a layered command-line application. A thin CLI layer parses subcommands (disk / carve / jpeg / image), dispatches to one of four module packages, and prints a JSON report. Shared low-level helpers (cluster-aligned I/O, hex dumps, FILETIME and FAT timestamp conversion) live in a common utils package. Synthetic dataset generation and the test/benchmark suite are separate top-level packages, so analysis code and evaluation code never mix."));
children.push(...FIG("architecture.png", 620, 381, "Figure 1 — dftoolkit architecture: CLI layer, four forensic modules, shared utils, and the evaluation pipeline."));

children.push(H2("3.2  Design decisions at the architecture level"));
children.push(bullet([B("Why a CLI toolkit rather than a GUI? "), T("The deliverable is analysis logic, not interface code. A CLI is scriptable, composes into pipelines, and — critically for a course project — makes every experiment reproducible from a command line that can be quoted in the report.")]));
children.push(bullet([B("Why one process per subcommand? "), T("Carving and CMFD are CPU-bound; isolating them in subcommands keeps memory profiles independent and avoids one slow module blocking another during evaluation.")]));
children.push(bullet([B("Why JSON output? "), T("The report needs tables of exact numbers (validator test counts, benchmark timings, verdicts). JSON output means the numbers in this document are literally the tool's output, eliminating transcription errors.")]));

children.push(H2("3.3  Data flow"));
children.push(P("A typical investigation flows bottom-up: a raw image enters disk info (volume layer), the discovered partition offset feeds disk fat32 or disk ntfs (file-system layer), interesting regions feed carve scan / carve bgc (object layer), and recovered images feed image cmfd / image exif / image ela (content layer). Each stage is independently runnable, which mirrors the TSK philosophy of small tools with one job each."));

// ===== 4 detailed design =====
children.push(H1("4  Detailed Design"));

children.push(H2("4.1  fsanalysis — volume and file-system analysis"));
children.push(H3("4.1.1  MBR and GPT parsing"));
children.push(P([T("The MBR parser validates the 0x55AA signature at bytes 510–511, decodes the four 16-byte partition entries at offset 446 and reports each entry's type, bootable flag, LBA start and length. If an entry has type 0xEE the parser additionally walks the GPT: header signature “EFI PART” at LBA 1, disk GUID, partition-entry array LBA, and the 128-byte entries with their mixed-endian GUIDs. "), B("Design note: "), T("the signature constant is 0xAA55 because bytes 55 AA read little-endian equal 0xAA55 — a subtle off-by-endianness bug that was caught by the test suite (see §5.3).")]));

children.push(H3("4.1.2  FAT32: BPB, FAT chains and deleted-entry recovery"));
children.push(P([T("The parser decodes the BPB (bytes per sector, sectors per cluster, reserved sectors, FAT count, FAT size, root cluster), reads the first FAT into a 32-bit entry list masked to 28 bits, and walks directory cluster chains starting at the root cluster. Directory entries are decoded per the FDT layout, including 0xE5 deleted entries and long-file-name entries. "), B("Recovery heuristic and its justification: "), T("deleting a file clears its FAT chain, so the only surviving pointers are the directory entry's first cluster and size. We reconstruct the file as the contiguous run of clusters starting at the first cluster, which is exact for first-available allocation (true for our synthetic volume and the common case after simple deletion) and a documented heuristic in real tools; the recovered file is validated by actually decoding it, so a wrong assumption is detected rather than silently reported.")]));

children.push(H3("4.1.3  NTFS $MFT and timestomping detection"));
children.push(P([T("Each 1024-byte record is fixup-processed (update sequence array applied to the sector tails), then its attribute chain is walked: 0x10 $STANDARD_INFORMATION, 0x30 $FILE_NAME, 0x80 $DATA, supporting resident payloads and non-resident data runs with signed relative cluster offsets. "), B("The timestomping rule and why it works: "), T("when a file is renamed or moved into a directory, Windows rewrites the $FILE_NAME attribute, so $FN.created can only move forward in time relative to $SI.created. A $FN.created earlier than $SI.created is therefore impossible under normal operation and is the classic signature of a tool that rewrote $SI times only. The detector flags (a) $FN.created < $SI.created and (b) drift beyond one hour, and reports both timestamps so the finding can be checked by hand.")]));
children.push(...CODE([
  "def _check_timestomping(rec):",
  "    si, fn = si_timestamps(rec), fn_timestamps(rec)",
  "    delta = (fn.created - si.created).total_seconds()",
  "    if delta < -2:                       # $FN predates $SI: impossible",
  "        rec.timestomping = True          # by rename/move semantics",
  "    elif abs(delta) > TIMESTAMP_DELTA_LIMIT:   # > 1 h drift",
  "        rec.timestomping = True",
]));
children.push(CAP("Listing 1 — the $SI/$FN timestomping rule with explicit semantics."));

children.push(H3("4.1.4  Keyword and hash-set search"));
children.push(P([T("Keyword search scans the raw bytes for the encoded needle and reports every hit with byte offset, sector number and a hex context window; UTF-16LE search covers Windows-style text. Hash screening implements the NSRL idea: an investigator-supplied set of MD5 values of known files is compared against the MD5 of each region of interest (carved files or cluster runs), and every region is classified "), I("known"), T(" or "), I("unknown"), T(". This turns hash libraries from an abstract lecture slide into a working triage filter.")]));

children.push(H2("4.2  carving — signature carving and bi-fragmentation gap carving"));
children.push(H3("4.2.1  Multi-type signature scanner"));
children.push(P("The scanner pairs every header signature (JPEG SOI, PNG signature, GIF87a/89a, %PDF-, PK\\x03\\x04) with the nearest following footer of the same type and extracts the byte range. Each object is then validated with type-specific logic: JPEGs through the validator below, PNG/GIF by decoding, PDF by structure, ZIP by the central-directory marker. Objects that fail validation are still reported (marked invalid) — a carving tool must not hide evidence just because it is damaged."));

children.push(H3("4.2.2  The validation pyramid"));
children.push(P([T("Naive carving produces two classes of false positives that pure header/footer logic cannot reject: "), B("truncated scans"), T(" (libjpeg pads missing MCUs with grey, so a cut-off JPEG still “decodes”) and "), B("candidates with foreign entropy"), T(" appended before the footer. The JpegValidator therefore implements four escalating levels: ")]));
children.push(bullet([B("L1 fast structural check "), T("— O(n) marker walk: header/footer present, no nested SOI, no stray RST markers outside a scan, segment lengths consistent, EOI terminates the object exactly.")]));
children.push(bullet([B("L1.5 bit-precise entropy validation "), T("— the decisive level. The DHT/SOF/SOS segments are parsed, the expected MCU count is computed from the SOF dimensions and sampling factors, and the entropy stream is Huffman-decoded MCU by MCU. Rejects both false-positive classes above; runs on every BGC candidate.")]));
children.push(bullet([B("L2 full decode "), T("— PIL decodes the candidate; catches what structural checks miss.")]));
children.push(bullet([B("L2b continuity metric "), T("— mean absolute adjacent-pixel difference (the course's mean-edge-difference metric): a correctly reassembled photo is smooth, a mismatched assembly has seams and scores higher.")]));
children.push(...CODE([
  "# L1.5, the decisive check: exact MCU accounting",
  "expected_mcus = ceil(width/(8*hmax)) * ceil(height/(8*vmax))",
  "for _ in range(expected_mcus):",
  "    for h, v, tdc, tac in mcu_comps:",
  "        for _ in range(h*v): self._decode_block(br, tdc, tac)",
  "if br.i < len(cleaned)-1 and any(cleaned[br.i+1:]):",
  "    raise _Invalid()   # leftover entropy = foreign data before EOI",
]));
children.push(CAP("Listing 2 — bit-precise entropy validation: the scan must contain exactly the MCUs implied by the SOF."));
children.push(P([B("Why the pyramid? "), T("BGC tests thousands of candidate assemblies; L1 costs microseconds and rejects most, L1.5 costs microseconds-to-milliseconds and rejects the rest of the structural junk, and the expensive PIL decode runs only on survivors. In the benchmark (§5.4) 11 343 candidates reach L1 but only 88 reach L1.5 and far fewer reach L2 — the ordering is what makes BGC affordable.")]));

children.push(H3("4.2.3  Gap carving phase"));
children.push(P([T("For every (header-cluster, footer-cluster) pair within a maximum span, BGC removes g = 0..G_MAX consecutive middle blocks at every legal position and validates each reassembly with the pyramid. Two choices matter: "), B("(1) span ordering — "), T("pairs are tried in increasing span so parsimonious explanations (contiguous files) win before long spans that could produce structurally valid but semantically wrong assemblies; "), B("(2) overlap resolution — "), T("when several pairs validate, the candidate with the best continuity score claims its clusters first and overlapping candidates are dropped, preventing the same clusters from being reported as two different files.")]));

children.push(H2("4.3  orphanjpeg — decoding orphaned fragments"));
children.push(P([T("An orphan fragment is entropy-coded data without a JPEG header. The decoder first extracts the Huffman tables, dimensions and component layout from a reference JPEG (same encoder/camera, e.g. another file from the same case). It then slides a bit-level decoder over the cleaned (de-stuffed) fragment: at each bit offset it decodes DC coefficients only. Because Huffman codes are prefix-free and self-synchronising, decoding either proceeds cleanly or hits a 16-bit pattern matching no codeword (the paper's "), I("invalid codeword"), T("); runs of at least a minimum block count are recorded as synchronised fragments, and the scan resumes after the longest run. "), B("Why DC only? "), T("A DC coefficient is one number per 8×8 block — a few bits per block — yet it is the block's mean level. Painting one solid 8×8 block per DC value reconstructs a recognisable low-resolution preview (Figure 3), which is exactly the evidence granularity needed to decide whether a fragment is worth pursuing; decoding full AC sets would be far more fragile to misalignment.")]));

children.push(H2("4.4  imgforensics — image forgery detection"));
children.push(H3("4.4.1  Copy-move forgery detection"));
children.push(P([T("The image is divided into 16×16 luminance blocks sampled every 4 pixels (overlapping blocks). Each block yields a 6-dimensional feature: mean, variance and four quadrant means — chosen over Mahdian & Saic's blur moment invariants because the threat model is duplicated, not geometrically distorted, content, and the simpler features are faster and easier to explain. Features are lexicographically sorted so matching blocks become neighbours; adjacent features within a distance tolerance form candidate pairs; pairs closer than a spatial threshold are dropped; surviving pairs vote on their shift vector and shifts with enough votes mark the duplicated region, which is fused into a binary mask. "), B("Known limitation: "), T("on smooth gradient backgrounds, translated blocks share identical statistics, inflating candidate pairs — the offset-voting filter and the spatial-distance threshold are what separate real duplications from this degenerate case, and the limitation is discussed in §5.5.")]));

children.push(H3("4.4.2  JPEG/EXIF header authentication"));
children.push(P([T("The authenticator parses the APP1 EXIF structure (TIFF byte order, IFD0, ExifIFD, GPS IFD, IFD1 thumbnail), the DQT quantization tables and the SOF dimensions, then applies five checks: ")]));
children.push(bullet([B("C1 "), T("EXIF container present and TIFF structure well-formed;")]));
children.push(bullet([B("C2 "), T("camera metadata (Make/Model) present — a stripped or rebuilt header is a red flag;")]));
children.push(bullet([B("C3 "), T("thumbnail present and aspect-consistent with the main image — re-saved/tampered files routinely lose or break the thumbnail;")]));
children.push(bullet([B("C4 "), T("quantization tables present; their MD5 acts as a camera/encoder signature comparable across files of one device;")]));
children.push(bullet([B("C5 "), T("an 8×8 blockiness ratio (gradient energy on block boundaries vs. inside blocks) as a double-compression "), I("indicator"), T(".")]));
children.push(P([B("Decision policy: "), T("only structural evidence (C1, C3) drives the suspicious verdict. C5 is reported but deliberately excluded from the verdict because blockiness also depends on image content; a forensics tool must not accuse on a heuristic.")]));

children.push(H3("4.4.3  Error level analysis"));
children.push(P("ELA re-encodes the image at fixed quality 90 and diffs it against the original. Uniformly-compressed regions show a uniform error floor; a pasted region with a different compression history lights up. The implementation reports per-tile statistics (16×16 tiles), flags tiles significantly above the mean error, and saves an amplified error map (Figure 5)."));

// ===== 5 testing =====
children.push(H1("5  Testing"));

children.push(H2("5.1  Synthetic dataset design"));
children.push(P([B("Why synthetic data? "), T("The requirements call for reproducible, self-contained evaluation. All evidence is generated by "), I("tests/build_datasets.py"), T(": a 100 KB raw image containing two contiguous JPEGs, one PNG, one bi-fragmented JPEG (base fragment / 3-cluster decoy gap / second fragment) and six fake-header/footer decoy clusters; a FAT32 volume with two live files and one deleted JPEG whose FAT chain was cleared; a bare $MFT stream with a clean record and a timestomped record ($FN.created set back to 2024); an orphan JPEG entropy fragment (middle half of a reference JPEG's entropy stream); and image-forensics specimens (copy-move forgery, splice, EXIF-stripped re-save). Ground truth is recorded in a manifest, so exact-match scoring is mechanical.")]));

children.push(H2("5.2  Correctness test suite"));
children.push(table([
  ["Test", "Verifies", "Result", "Time (s)"],
  ["disk_info_mbr_gpt", "FR-1: protective MBR + GPT partitions decoded", "PASS", "0.03"],
  ["fat32_analysis_recovery", "FR-2/3: BPB, FAT stats, 0xE5 recovery decodes", "PASS", "0.03"],
  ["ntfs_mft_timestomping", "FR-4/5: fixup, attributes, stomping flagged", "PASS", "0.00"],
  ["keyword_hash_search", "FR-6: keyword offsets + known/unknown verdicts", "PASS", "0.01"],
  ["cli_disk_search", "end-to-end CLI via subprocess", "PASS", "0.37"],
  ["carve_scan_signatures", "FR-7: multi-type carving, decoys rejected", "PASS", "0.01"],
  ["carve_bgc_fragmented", "FR-8: fragmented JPEG byte-exact; naive fails", "PASS", "2.70"],
  ["orphanjpeg_fragment", "FR-9: sync run found, preview rendered", "PASS", "0.24"],
  ["cmfd_copy_move", "FR-10: consistent pairs + non-empty mask", "PASS", "2.29"],
  ["exif_authentication", "FR-11: clean passes, stripped flagged", "PASS", "0.01"],
  ["ela_splice_detection", "FR-12: high-error tiles around splice", "PASS", "0.11"],
], [28, 42, 14, 16]));
children.push(CAP("Table 2 — correctness suite: 11/11 PASS (results/results.json)."));

children.push(H2("5.3  Selected results"));
children.push(P([B("File-system forensics. "), T("The FAT32 volume reports 3 root entries including the deleted “?ECRET.JPG”; recovery reconstructs its cluster run from the first-cluster pointer and the recovered bytes decode as the original 100×80 image (Figure 2). The NTFS stream parses 3 records; record 2 (“evidence.jpg”) is flagged because its $FN.created (2024-01-01) predates its $SI.created (2026-12-01) — impossible under rename/move semantics — and the report prints both timestamps as evidence.")]));
children.push(...FIG("recovered_secret.jpg", 200, 160, "Figure 2 — the deleted FAT32 file recovered from a cleared FAT chain, decoded to prove correctness."));
children.push(P([B("Carving. "), T("The signature scanner finds 7 objects (6 JPEG candidates, 1 PNG), of which 4 validate; the fake-header/footer decoy clusters are correctly rejected by the validator. BGC recovers all 3 ground-truth objects byte-exact, including the bi-fragmented JPEG with its decoy gap removed (gap = 1 cluster in the winning assembly), while the naive baseline recovers only the 2 contiguous files — exactly the fragmentation gap the course highlights.")]));

children.push(...FIG("orphan_preview.png", 400, 300, "Figure 3 — DC-only preview reconstructed from a header-less JPEG entropy fragment (1003 DC coefficients, 167 MCUs rendered)."));
children.push(P([B("Orphan fragments. "), T("The bit-level scan found 70 synchronised runs in the orphan fragment; the best run yields 1003 DC coefficients and 167 rendered MCUs, producing the recognisable preview in Figure 3 — evidence that the fragment belongs to a real photograph, without any JPEG header.")]));

children.push(...FIG("cmfd_overlay.png", 380, 380, "Figure 4 — CMFD result: the duplicated region (source at (100,100), paste at (300,250)) is highlighted by the tamper mask."));
children.push(...FIG("ela_map.png", 360, 360, "Figure 5 — ELA error map of the spliced image; the pasted patch (from a quality-60 source) shows elevated error."));
children.push(P([B("Image forensics. "), T("CMFD produces 455 offset-consistent pairs on the forged image and renders the mask in Figure 4. EXIF authentication reads Make “Canon”, Model “Canon EOS R6”, the thumbnail and a quantization-table signature; the same image re-saved without EXIF is flagged suspicious (C1 fails). ELA flags 20 high-error tiles with the map in Figure 5.")]));

children.push(H2("5.4  Performance"));
children.push(table([
  ["Benchmark", "Workload", "Time", "Notes"],
  ["Signature carving", "100 KB image", "0.002 s", "7 objects found"],
  ["BGC (full pipeline)", "fragmented 100 KB image", "2.48 s", "11 343 L1 tests, 88 L1.5 tests, 3 exact recoveries"],
  ["CMFD", "512×512 image, 16×16 blocks step 4", "1.14 s", "≈ 15 000 blocks"],
  ["FAT32 analysis", "37 KB volume", "0.001 s", "boot + FAT + root directory"],
  ["Keyword search", "100 KB image", "0.001 s", "full-image scan"],
], [24, 30, 14, 32]));
children.push(CAP("Table 3 — benchmark results (Python 3.13, single core, no GPU)."));
children.push(P([T("The BGC number illustrates why the validation pyramid matters: the expensive full-decode level runs only after two cheap filters, and the gap-carving loop dominates. CMFD cost is dominated by the feature matrix build (O(blocks × dims)); both are acceptable at educational scale and would parallelise trivially.")]));

children.push(H2("5.5  Threats to validity and limitations"));
children.push(bullet([T("The synthetic gradient background inflates CMFD candidate pairs on the clean image (444 vs. 455 on the forged one): translated gradient blocks share statistics. The offset-voting filter still isolates the true duplication, but on real photographs the feature set should be upgraded (e.g. DCT or blur-moment invariants) and the distance threshold tuned.")]));
children.push(bullet([T("BGC complexity is O(pairs × G × positions) and assumes the base fragment precedes the second fragment physically; the out-of-order case taught in the course is not yet assembled by the CLI (the ground-truth loader does handle it).")]));
children.push(bullet([T("The NTFS module consumes a bare $MFT stream, not a full NTFS volume with $DATA run resolution of the $MFT itself; the parsing logic (fixup, attributes, runs) is complete but volume mounting is out of scope.")]));
children.push(bullet([T("DC previews are blocky by construction (8×8 blocks); they are evidence enough to locate a fragment but not to identify content.")]));

// ===== 6 conclusion =====
children.push(H1("6  Conclusion"));
children.push(P("The project turned the four content areas of the course into a working, tested toolkit. Eleven core functions — volume analysis, file-system analysis with deleted-data recovery and anti-forensic timestamp detection, keyword and hash-set triage, signature carving, bi-fragmentation gap carving with a four-level validation pyramid, orphaned-fragment decoding via Huffman self-synchronisation, and three image-forgery techniques — were implemented from first principles, each with an explicit design rationale. The synthetic-dataset approach made every claim in this report mechanically checkable: 11/11 correctness tests pass and five benchmarks quantify the cost of each technique. The main lesson validated by the experiments is the course's central theme: reliable forensics comes from validating cheaply first and expensively last, and from never trusting a single structure — headers lie, timestamps lie, but combined cross-checks ($SI vs $FN, header vs entropy stream, thumbnail vs main image) expose the manipulation."));

children.push(H1("References"));
const refs = [
  "[1] Course slides: FileSystem.pptx; FileCarving.pptx; Carving Orphaned JPEG File Fragments.pptx; Image Forgery Detection 2026.pptx (Digital Forensics, 2026).",
  "[2] S. Garfinkel. Carving Contiguous and Fragmented Files with Fast Object Validation. DFRWS 2007.",
  "[3] S. Uzun, H. Pak, N. Bora, S. Guclu. Carving Orphaned JPEG File Fragments. IEEE Transactions on Information Forensics and Security, 2015.",
  "[4] B. Mahdian, S. Saic. Detection of copy-move forgery using a method based on blur moment invariants. Forensic Science International, 171(2-3), 2007.",
  "[5] The Sleuth Kit — forensic command line tools (design reference for the volume/file-system layer).",
];
refs.forEach((r) => children.push(new Paragraph({
  spacing: { after: 80 }, indent: { left: 360, hanging: 360 },
  children: [new TextRun({ text: r, size: 20 })],
})));

children.push(H1("Appendix A  Source Code Repository"));
children.push(P([T("The complete source code (toolkit, synthetic dataset generator, test suite, benchmark and this report's generation scripts) is version-controlled with Git in seven staged commits. Public repository URL: "), B("https://github.com/<your-username>/dftoolkit"), T("  (final URL as submitted; repository root contains README.md with build and usage instructions).")]));
children.push(P([I("Commit history: scaffold → fsanalysis → carving → orphanjpeg → imgforensics → tests → docs.")]));

// ---------------- document ----------------
const doc = new Document({
  creator: "Liu Jiming (202521081302)",
  lastModifiedBy: "Liu Jiming (202521081302)",
  title: "dftoolkit: An Educational Digital Forensics Toolkit — Final Course Project",
  subject: "Digital Forensics Final Report",
  description: "Final course report for Digital Forensics, Student ID 202521081302.",
  numbering: {
    config: [{
      reference: "bullets",
      levels: [{
        level: 0, format: LevelFormat.BULLET, text: "•", alignment: AlignmentType.LEFT,
      }],
    }],
  },
  styles: {
    default: {
      document: { run: { font: "Arial", size: 22 } },
    },
    paragraphStyles: [
      { id: "Heading1", name: "Heading 1", basedOn: "Normal", next: "Normal", quickFormat: true,
        run: { size: 32, bold: true, font: { ascii: "Arial", hAnsi: "Arial", eastAsia: "Microsoft YaHei" } },
        paragraph: { spacing: { before: 320, after: 200 }, outlineLevel: 0 } },
      { id: "Heading2", name: "Heading 2", basedOn: "Normal", next: "Normal", quickFormat: true,
        run: { size: 26, bold: true, font: { ascii: "Arial", hAnsi: "Arial", eastAsia: "Microsoft YaHei" } },
        paragraph: { spacing: { before: 240, after: 160 }, outlineLevel: 1 } },
      { id: "Heading3", name: "Heading 3", basedOn: "Normal", next: "Normal", quickFormat: true,
        run: { size: 23, bold: true, font: { ascii: "Arial", hAnsi: "Arial", eastAsia: "Microsoft YaHei" } },
        paragraph: { spacing: { before: 200, after: 120 }, outlineLevel: 2 } },
    ],
  },
  sections: [{
    properties: {
      page: {
        size: { width: 11906, height: 16838 },     // A4
        margin: { top: 1440, right: 1440, bottom: 1440, left: 1440 },
      },
    },
    children,
  }],
});

Packer.toBuffer(doc).then((buf) => {
  const out = path.join(__dirname, "dftoolkit_report.docx");
  fs.writeFileSync(out, buf);
  console.log("written", out, buf.length, "bytes");
});
