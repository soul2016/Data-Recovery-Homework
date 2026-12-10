"""Copy-Move Forgery Detection (CMFD) by block matching.

Course reference: Image Forgery Detection 2026.pptx — CMFD pipeline
(Mahdian & Saic 2007): divide the image into overlapping blocks, compute a
robust feature per block, lexicographically sort the features, find matching
block pairs, filter by offset consistency and spatial distance, and build a
tamper mask.

Feature choice (design decision, documented in the report):
  mean + variance + 4 quadrant means of the luminance block — cheap,
  robust to mild JPEG re-compression, and sufficient to distinguish
  duplicated textured regions on synthetic test images. (Blur-moment
  invariants are the paper's alternative; we trade invariance for
  interpretability and speed at educational image sizes.)
"""

import numpy as np
from PIL import Image


def _features(gray: np.ndarray, block: int, step: int):
    """Slide a block window and build the feature matrix.

    Returns (features[N, 6], positions[N, 2]) where N blocks are sampled at
    (row, col) top-left corners, stride `step` (overlapping blocks).
    """
    H, W = gray.shape
    positions = []
    feats = []
    half = block // 2
    for y in range(0, H - block + 1, step):
        for x in range(0, W - block + 1, step):
            b = gray[y:y + block, x:x + block].astype(np.float32)
            q = [b[:half, :half].mean(), b[:half, half:].mean(),
                 b[half:, :half].mean(), b[half:, half:].mean()]
            feats.append([b.mean(), b.std() ** 2] + q)
            positions.append((y, x))
    return np.array(feats, dtype=np.float32), np.array(positions)


def detect_copy_move(image_path, block=16, step=4, match_tol=2.0,
                     min_dist=32, offset_votes=4, out_mask=None):
    """Detect duplicated (copy-move) regions.

    Returns a result dict: list of matched block pairs grouped by shift
    vector, the fused tamper mask statistics and (optionally) a mask PNG.

    Pipeline
      1. luminance blocks -> features, lexicographic sort
      2. neighbouring features in sorted order that match within match_tol
         become candidate pairs (norm distance < tol)
      3. pairs too close spatially (< min_dist) are discarded
      4. surviving pairs vote on their shift vector (dx, dy); shift vectors
         gathering >= offset_votes pairs mark the duplicated region
      5. mask = union of the involved blocks
    """
    img = Image.open(image_path).convert("L")
    gray = np.asarray(img, dtype=np.float32)
    H, W = gray.shape

    feats, pos = _features(gray, block, step)

    # lexicographic sort of feature rows
    order = np.lexsort(feats.T[::-1])       # sort by first column, then next...
    sf = feats[order]
    sp = pos[order]

    # candidate pairs: adjacent in sorted space
    pairs = []
    for i in range(len(sf) - 1):
        d = np.linalg.norm(sf[i + 1] - sf[i])
        if d < match_tol:
            a, b = sp[i], sp[i + 1]
            dist = abs(a[0] - b[0]) + abs(a[1] - b[1])
            if dist >= min_dist:
                pairs.append((int(a[1]), int(a[0]), int(b[1]), int(b[0])))

    # offset voting
    from collections import defaultdict
    votes = defaultdict(list)
    for x1, y1, x2, y2 in pairs:
        votes[(x2 - x1, y2 - y1)].append((x1, y1, x2, y2))
    regions = [p for vec, plist in votes.items()
               if len(plist) >= offset_votes for p in plist]

    # build mask
    mask = np.zeros((H, W), dtype=np.uint8)
    for x1, y1, x2, y2 in regions:
        mask[y1:y1 + block, x1:x1 + block] = 255
        mask[y2:y2 + block, x2:x2 + block] = 255

    if out_mask:
        Image.fromarray(mask).save(out_mask)

    return {
        "image": str(image_path),
        "blocks_total": len(feats),
        "candidate_pairs": len(pairs),
        "consistent_pairs": len(regions),
        "shift_vectors": {f"{dx},{dy}": len(pl)
                          for (dx, dy), pl in votes.items()
                          if len(pl) >= offset_votes},
        "tampered_fraction": float((mask > 0).mean()),
        "mask": out_mask,
    }
