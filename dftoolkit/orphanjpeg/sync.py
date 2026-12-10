"""Huffman self-synchronisation scanning for orphaned JPEG fragments.

Course reference: "Carving Orphaned JPEG File Fragments" (Uzun, Pak, Bora,
Guclu — IEEE TIFS 2015) as taught in the course PPT.

Key ideas implemented
  * Huffman codes are prefix-free AND self-synchronizing: a decoder that
    starts mid-stream either parses cleanly or hits an *invalid codeword*
    (16 bits that match no codeword prefix). After garbage, the decoder
    re-synchronises with the encoder's bit alignment.
  * An "orphan fragment" is entropy-coded data with NO JPEG header. We
    borrow the Huffman tables from a reference JPEG (same camera/encoder,
    e.g. recovered from another file in the same case) and slide a bit-level
    decoder over the fragment.
  * We decode ONLY DC coefficients (each 8x8 block's average level) — a
    small amount of data that still yields a recognisable low-resolution
    preview (the paper's main reconstruction strategy).
"""

import struct


class _InvalidCodeword(Exception):
    pass


class _BitStream:
    """MSB-first bit reader over cleaned entropy bytes."""

    __slots__ = ("d", "nbits", "i", "b")

    def __init__(self, data):
        self.d = data
        self.nbits = len(data) * 8
        self.i = 0
        self.b = 0

    def remaining(self):
        return self.nbits - (self.i * 8 + self.b)

    def read_bit(self):
        if self.i >= len(self.d):
            raise _InvalidCodeword("end of stream")
        v = (self.d[self.i] >> (7 - self.b)) & 1
        self.b += 1
        if self.b == 8:
            self.b = 0
            self.i += 1
        return v

    def read_bits(self, n):
        v = 0
        for _ in range(n):
            v = (v << 1) | self.read_bit()
        return v


def clean_entropy(data):
    """Remove byte stuffing (FF00 -> FF) and RSTn markers; stop at a real
    marker (e.g. EOI) if one appears."""
    out = bytearray()
    i = 0
    while i < len(data):
        b = data[i]
        if b == 0xFF and i + 1 < len(data):
            n = data[i + 1]
            if n == 0x00:
                out.append(0xFF)
                i += 2
                continue
            if 0xD0 <= n <= 0xD7:
                i += 2
                continue
            break                       # real marker (EOI or next SOS)
        out.append(b)
        i += 1
    return bytes(out)


class ReferenceTables:
    """Huffman tables and frame configuration taken from a reference JPEG."""

    def __init__(self):
        self.dc_tables = {}     # table id -> {(length, code): symbol}
        self.ac_tables = {}
        self.width = 0
        self.height = 0
        self.sof_comps = []     # [(id, h, v, tq)]
        self.sos_comps = []     # [(id, dc_id, ac_id)]


def parse_reference(data: bytes) -> ReferenceTables:
    """Parse a *complete* reference JPEG for its DHT/SOF/SOS configuration."""
    ref = ReferenceTables()
    i = 2
    while i < len(data) - 1:
        if data[i] != 0xFF:
            i += 1
            continue
        m = data[i + 1]
        if m in (0x00, 0xFF, 0x01) or 0xD0 <= m <= 0xD7:
            i += 2
            continue
        if m == 0xD8:
            i += 2
            continue
        if m == 0xD9 or m == 0xDA:
            if m == 0xDA:
                # record SOS then keep scanning is unnecessary for tables
                seglen = int.from_bytes(data[i + 2:i + 4], "big")
                seg = data[i + 4:i + 2 + seglen]
                n = seg[0]
                for c in range(n):
                    cid = seg[1 + c * 2]
                    b = seg[2 + c * 2]
                    ref.sos_comps.append((cid, b >> 4, b & 0x0F))
            break
        if i + 4 > len(data):
            break
        seglen = int.from_bytes(data[i + 2:i + 4], "big")
        if seglen < 2:
            break
        seg = data[i + 4:i + 2 + seglen]
        if m == 0xC4:
            _parse_dht(seg, ref)
        elif m in (0xC0, 0xC1):
            ref.height = int.from_bytes(seg[1:3], "big")
            ref.width = int.from_bytes(seg[3:5], "big")
            nc = seg[5]
            for c in range(nc):
                cid = seg[6 + c * 3]
                hv = seg[7 + c * 3]
                tq = seg[8 + c * 3]
                ref.sof_comps.append((cid, hv >> 4, hv & 0x0F, tq))
        i += 2 + seglen
    if not ref.dc_tables or not ref.sof_comps or not ref.sos_comps:
        raise ValueError("reference JPEG lacks DHT/SOF/SOS")
    return ref


def _parse_dht(seg, ref):
    p = 0
    while p < len(seg):
        tc_th = seg[p]
        tc, th = tc_th >> 4, tc_th & 0x0F
        p += 1
        counts = seg[p:p + 16]
        p += 16
        total = sum(counts)
        syms = seg[p:p + total]
        p += total
        table = {}
        code = 0
        k = 0
        for ln in range(1, 17):
            for _ in range(counts[ln - 1]):
                table[(ln, code)] = syms[k]
                k += 1
                code += 1
            code <<= 1
        (ref.dc_tables if tc == 0 else ref.ac_tables)[th] = table


def _decode_symbol(bs: _BitStream, table):
    """Decode one Huffman symbol; raise _InvalidCodeword if no codeword
    matches within 16 bits (the paper's invalid-codeword detection)."""
    code = 0
    for length in range(1, 17):
        code = (code << 1) | bs.read_bit()
        sym = table.get((length, code))
        if sym is not None:
            return sym
    raise _InvalidCodeword()


def _extend(v, s):
    """JPEG 'extend' — turn a category-s magnitude into a signed value."""
    if s == 0:
        return 0
    return v if v >= (1 << (s - 1)) else v - (1 << s) + 1


def _mcu_grid(ref):
    hmax = max(c[1] for c in ref.sof_comps)
    vmax = max(c[2] for c in ref.sof_comps)
    mcus_x = -(-ref.width // (8 * hmax))
    mcus_y = -(-ref.height // (8 * vmax))
    return hmax, vmax, mcus_x, mcus_y


def dc_decode_stream(cleaned: bytes, ref: ReferenceTables, max_mcus=None):
    """Decode ONLY the DC coefficients of a cleaned entropy stream.

    Returns (dc_triples, bits_consumed, stopped_clean):
      dc_triples: list of (comp_id, dc_level) in decode order
      stopped_clean: True if the stream ended while still in valid sync
    The decoder is lenient about the end of stream (truncated final block)
    but strict about invalid codewords.
    """
    bs = _BitStream(cleaned)
    sampling = {cid: (h, v) for cid, h, v, _ in ref.sof_comps}
    mcu_comps = []
    for cid, tdc, _tac in ref.sos_comps:
        if cid not in sampling or tdc not in ref.dc_tables:
            raise ValueError(f"SOS references unknown component/table {cid}/{tdc}")
        mcu_comps.append((cid, ref.dc_tables[tdc], *sampling[cid]))
    pred = {c[0]: 0 for c in mcu_comps}
    triples = []
    hmax, vmax, mcus_x, mcus_y = _mcu_grid(ref)
    total = (max_mcus or mcus_x * mcus_y)
    consumed_end = 0
    try:
        for mi in range(total):
            for cid, table, h, v in mcu_comps:
                for _b in range(h * v):
                    s = _decode_symbol(bs, table) & 0x0F
                    diff = _extend(bs.read_bits(s) if s else 0, s)
                    pred[cid] += diff
                    triples.append((cid, pred[cid]))
                    consumed_end = bs.i * 8 + bs.b
        stopped_clean = True
    except _InvalidCodeword:
        stopped_clean = False
        consumed_end = bs.i * 8 + bs.b
    return triples, consumed_end, stopped_clean


def find_fragments(cleaned: bytes, ref: ReferenceTables,
                   min_blocks=4, max_mcus=None):
    """Slide a bit-level DC decoder over the fragment to locate its
    self-synchronisation points (the orphan-fragment recovery scan).

    Returns a list of runs:
      {start_bit, end_bit, n_dc, clean_end, triples}
    Only runs with at least `min_blocks` DC coefficients are kept; runs are
    non-overlapping, longest-first per scan position (parsimony).
    """
    total_bits = len(cleaned) * 8
    runs = []
    pos = 0
    while pos < total_bits - 8:
        # shift the byte stream so decoding starts at bit offset `pos`
        shifted = _bit_shift(cleaned, pos)
        triples, consumed, clean = dc_decode_stream(shifted, ref, max_mcus)
        if len(triples) >= min_blocks:
            runs.append({
                "start_bit": pos,
                "end_bit": pos + consumed,
                "n_dc": len(triples),
                "clean_end": clean,
                "triples": triples,
            })
            pos = pos + max(consumed, 1)   # resume after the valid run
        else:
            pos += 1                       # bit-level resync search
    runs.sort(key=lambda r: -r["n_dc"])
    return runs


def _bit_shift(data: bytes, nbits: int) -> bytes:
    """Return data with the first nbits bits dropped (bit-level window),
    zero-padded at the end."""
    if nbits <= 0:
        return data
    nbytes = nbits // 8
    bit = nbits % 8
    if nbytes >= len(data):
        return b""
    out = bytearray(data[nbytes:])
    if bit:
        for i in range(len(out)):
            nxt = out[i + 1] if i + 1 < len(out) else 0
            out[i] = ((out[i] << bit) | (nxt >> (8 - bit))) & 0xFF
    return bytes(out)
