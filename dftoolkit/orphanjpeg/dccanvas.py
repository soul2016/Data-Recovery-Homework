"""Render a low-resolution preview image from decoded DC coefficients.

A DC coefficient is the mean level of an 8x8 block, so painting one solid
8x8 (level+128) block per DC value reconstructs a recognisable thumbnail —
the core reconstruction strategy of the orphaned-fragment paper.
"""

from PIL import Image


def _mcu_grid(ref):
    hmax = max(c[1] for c in ref.sof_comps)
    vmax = max(c[2] for c in ref.sof_comps)
    mcus_x = -(-ref.width // (8 * hmax))
    mcus_y = -(-ref.height // (8 * vmax))
    return hmax, vmax, mcus_x, mcus_y


def _ycc_to_rgb(y, cb, cr):
    # BT.601, JPEG full-range
    r = y + 1.402 * (cr - 128)
    g = y - 0.344136 * (cb - 128) - 0.714136 * (cr - 128)
    b = y + 1.772 * (cb - 128)
    return (max(0, min(255, int(r))),
            max(0, min(255, int(g))),
            max(0, min(255, int(b))))


def render_dc_preview(triples, ref, out_path, scale=2):
    """Paint DC coefficients into a preview PNG.

    triples : flat decode-order list [(comp_id, dc_level), ...] as produced
              by sync.dc_decode_stream / sync.find_fragments (levels are the
              per-component running predictors, i.e. real DC values).
    ref     : sync.ReferenceTables (width/height/sampling factors)
    scale   : integer upscale for a more viewable preview
    """
    hmax, vmax, mcus_x, mcus_y = _mcu_grid(ref)
    W, H = ref.width, ref.height

    img = Image.new("RGB", (W, H), (16, 16, 16))
    px = img.load()

    sampling = {cid: (h, v) for cid, h, v, _ in ref.sof_comps}
    order = []                       # SOS component order: [(cid, h, v)]
    for cid, _tdc, _tac in ref.sos_comps:
        if cid not in sampling:
            raise ValueError(f"SOS component {cid} missing in SOF")
        order.append((cid, *sampling[cid]))

    y_id = order[0][0]
    chroma_ids = [c[0] for c in order[1:]]
    is_color = len(chroma_ids) >= 2

    it = iter(triples)
    rendered = 0
    truncated = False
    for mi in range(mcus_x * mcus_y):
        mcu_x = mi % mcus_x
        mcu_y = mi // mcus_x
        y_levels = []
        chroma = {}
        for cid, h, v in order:
            levels = []
            for _bi in range(h * v):
                try:
                    comp, level = next(it)
                except StopIteration:
                    truncated = True
                    break
                if comp != cid:
                    raise ValueError("triple stream out of component order")
                levels.append(level + 128)
            if truncated:
                break
            if cid == y_id:
                y_levels = levels
            else:
                chroma[cid] = sum(levels) / len(levels) if levels else 128
        if truncated:
            break

        cb = chroma.get(chroma_ids[0], 128) if is_color else 128
        cr = chroma.get(chroma_ids[-1], 128) if is_color else 128

        # paint each Y block individually (position within the MCU grid)
        for bi, yl in enumerate(y_levels):
            bx, by = bi % order[0][1], bi // order[0][1]
            x0 = mcu_x * hmax * 8 + bx * 8
            y0 = mcu_y * vmax * 8 + by * 8
            rgb = _ycc_to_rgb(yl, cb, cr) if is_color else \
                (yl, yl, yl)
            for yy in range(min(8, H - y0)):
                for xx in range(min(8, W - x0)):
                    px[x0 + xx, y0 + yy] = rgb
        rendered += 1

    if scale > 1:
        img = img.resize((W * scale, H * scale), Image.NEAREST)
    img.save(out_path)
    return {"rendered_mcus": rendered, "total_mcus": mcus_x * mcus_y,
            "truncated": truncated, "width": W, "height": H,
            "out": out_path}
