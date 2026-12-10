"""Error Level Analysis (ELA).

Course reference: Image Forgery Detection 2026.pptx — recompress the image
at a fixed JPEG quality and analyse the per-pixel error map: originally
uniform compression error becomes locally amplified in regions that were
pasted (different compression history) — a classic passive tampering localiser.
"""

import numpy as np
from PIL import Image

ELA_QUALITY = 90
ELA_SCALE = 15        # amplify the difference map for visibility


def run_ela(image_path, out_map=None, quality=ELA_QUALITY, scale=ELA_SCALE):
    img = Image.open(image_path).convert("RGB")
    buf = _save_jpeg(img, quality)
    recomp = Image.open(buf).convert("RGB")

    a = np.asarray(img, dtype=np.int16)
    b = np.asarray(recomp, dtype=np.int16)
    diff = np.abs(a - b).mean(axis=2)          # per-pixel mean channel error

    # grid statistics: 16x16 tiles, flag high-error tiles
    H, W = diff.shape
    tile = 16
    tiles = []
    for y in range(0, H - tile + 1, tile):
        for x in range(0, W - tile + 1, tile):
            t = diff[y:y + tile, x:x + tile]
            tiles.append((float(t.mean()), x, y))
    tiles.sort(key=lambda t: -t[0])
    flagged = [t for t in tiles if t[0] > max(4.0, 2.5 * float(np.mean([t[0] for t in tiles])))]

    if out_map:
        m = np.clip(diff * scale, 0, 255).astype(np.uint8)
        Image.fromarray(m).save(out_map)

    return {
        "file": str(image_path),
        "quality": quality,
        "mean_error": float(diff.mean()),
        "max_error": float(diff.max()),
        "high_error_tiles": [{"x": x, "y": y, "mean": round(v, 2)}
                             for v, x, y in flagged[:20]],
        "ela_map": out_map,
    }


def _save_jpeg(img, quality):
    import io
    buf = io.BytesIO()
    img.save(buf, "JPEG", quality=quality)
    buf.seek(0)
    return buf
