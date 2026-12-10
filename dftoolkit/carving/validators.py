"""Object validators for carving, ported and extended from the Assignment 3
implementation (Bi-fragmentation Gap Carving, Garfinkel DFRWS 2007).

Multi-level validation pyramid (cheap first, expensive last):
  Level 1  fast structural test   — JPEG marker walk, header/footer check
  Level 1.5 strict test           — bit-precise entropy-stream validation:
           Huffman-decode the scan and verify it contains EXACTLY the number
           of MCUs implied by the SOF dimensions (rejects truncated scans
           that libjpeg "decodes" with grey padding, and candidates with
           foreign entropy appended before EOI)
  Level 2  rigorous test          — full PIL decode
  Level 2b continuity metric      — mean edge difference (FileCarving.pptx
           slide 41): reassembled-but-wrong objects have seams/noise
"""

import io
from dataclasses import dataclass

from PIL import Image

SOI = b"\xff\xd8\xff"
EOI = b"\xff\xd9"


@dataclass
class ValidationStats:
    fast_tests: int = 0
    strict_tests: int = 0
    rigorous_tests: int = 0
    continuity_tests: int = 0


class _Invalid(Exception):
    pass


class _BitReader:
    """MSB-first bit reader over a cleaned (de-stuffed) entropy stream."""

    __slots__ = ("d", "i", "b")

    def __init__(self, data):
        self.d = data
        self.i = 0          # byte index
        self.b = 0          # bit index within byte

    def read_bit(self) -> int:
        if self.i >= len(self.d):
            raise _Invalid()            # entropy stream exhausted (truncated)
        v = (self.d[self.i] >> (7 - self.b)) & 1
        self.b += 1
        if self.b == 8:
            self.b = 0
            self.i += 1
        return v


class JpegValidator:
    """Pluggable multi-level object validator for JPEG objects."""

    def __init__(self):
        self.stats = ValidationStats()

    # ---- Level 1: fast structural test --------------------------
    def fast_check(self, data: bytes) -> bool:
        """Header/footer check + marker-walk. O(n), no decoding."""
        self.stats.fast_tests += 1
        if len(data) < 4 or not data.startswith(SOI) or not data.endswith(EOI):
            return False
        try:
            self._walk_markers(data)
            return True
        except _Invalid:
            return False

    def _walk_markers(self, d: bytes):
        i, n = 2, len(d) - 2          # keep room for trailing FFD9
        while i < n:
            if d[i] != 0xFF:
                raise _Invalid()
            m = d[i + 1]
            if m == 0xFF:             # fill bytes
                i += 1
                continue
            if m == 0xD8:
                raise _Invalid()      # nested SOI
            if 0xD0 <= m <= 0xD7 or m == 0x01 or m == 0x00:
                raise _Invalid()      # RST/stuffing outside a scan
            if m == 0xD9:
                raise _Invalid()      # early EOI (must be at the very end)
            if not (0xC0 <= m <= 0xFE):
                raise _Invalid()
            if i + 4 > n:
                raise _Invalid()
            seglen = int.from_bytes(d[i + 2:i + 4], "big")
            if seglen < 2 or i + 2 + seglen > n:
                raise _Invalid()
            i += 2 + seglen
            if m == 0xDA:             # SOS -> entropy-coded data follows
                self._walk_scan(d, i, len(d))   # full length: EOI lives at L-2
                return

    @staticmethod
    def _walk_scan(d: bytes, i: int, n: int):
        """Entropy-coded segment: FF00 byte-stuffing and RSTn are legal;
        anything else must be the final FFD9 ending exactly at EOF.
        Uses bytes.find so the scan runs at C speed."""
        L = len(d)
        while i < n:
            j = d.find(b"\xff", i, n)
            if j < 0:
                raise _Invalid()               # ran off the end without EOI
            m = d[j + 1]
            if m == 0x00 or 0xD0 <= m <= 0xD7:
                i = j + 2
                continue
            if m == 0xD9:
                if j + 2 != L:
                    raise _Invalid()           # EOI must terminate the object
                return
            raise _Invalid()                   # unexpected marker inside scan

    # ---- Level 2: rigorous test ---------------------------------
    def decode(self, data: bytes):
        """Full decode; returns a PIL image or None (counts as rigorous test)."""
        self.stats.rigorous_tests += 1
        try:
            img = Image.open(io.BytesIO(data))
            img.load()
            return img
        except Exception:
            return None

    # ---- Level 1.5: bit-precise entropy-stream validation --------
    def strict_check(self, data: bytes) -> bool:
        """Baseline-sequential JPEG entropy-stream validation (see module
        docstring)."""
        self.stats.strict_tests += 1
        try:
            return self._strict(data)
        except _Invalid:
            return False
        except (IndexError, KeyError, ValueError):
            return False

    def _strict(self, d: bytes) -> bool:
        dht = {}          # (class, id) -> {(length, code): symbol}
        sof = None        # (height, width, [(id, H, V)])
        sos = None        # ([(id, dc_id, ac_id)], entropy_start)
        nsos = 0
        i, L = 2, len(d)
        while i < L - 1:
            if d[i] != 0xFF:
                raise _Invalid()
            m = d[i + 1]
            if m == 0xFF:
                i += 1
                continue
            if m == 0xD8 or m == 0x01 or m == 0x00 or 0xD0 <= m <= 0xD7 \
                    or m == 0xD9 or not (0xC0 <= m <= 0xFE):
                raise _Invalid()
            if i + 4 > L:
                raise _Invalid()
            seglen = int.from_bytes(d[i + 2:i + 4], "big")
            if seglen < 2 or i + 2 + seglen > L:
                raise _Invalid()
            seg = d[i + 4:i + 2 + seglen]
            if m == 0xC4:                                   # DHT
                self._parse_dht(seg, dht)
            elif m in (0xC0, 0xC1):                         # baseline SOF
                sof = self._parse_sof(seg)
            elif 0xC2 <= m <= 0xCF:
                raise _Invalid()        # progressive/lossless/... unsupported
            elif m == 0xDA:                                 # SOS
                nsos += 1
                if nsos > 1:
                    raise _Invalid()    # multi-scan (progressive) unsupported
                sos = (self._parse_sos(seg), i + 2 + seglen)
                break               # entropy data follows; stop walking markers
            i += 2 + seglen
        if sof is None or sos is None or not dht:
            raise _Invalid()

        (height, width, sof_comps), (sos_comps, scan_start) = sof, sos
        if height <= 0 or width <= 0:
            raise _Invalid()
        hmax = max(c[1] for c in sof_comps)
        vmax = max(c[2] for c in sof_comps)
        expected_mcus = (-(-width // (8 * hmax))) * (-(-height // (8 * vmax)))

        sampling = {cid: (h, v) for cid, h, v in sof_comps}
        mcu_comps = []
        for cid, tdc, tac in sos_comps:
            if cid not in sampling:
                raise _Invalid()
            h, v = sampling[cid]
            if (0, tdc) not in dht or (1, tac) not in dht:
                raise _Invalid()
            mcu_comps.append((h, v, dht[(0, tdc)], dht[(1, tac)]))

        cleaned = self._clean_scan(d, scan_start, L - 2)   # EOI sits at L-2
        if cleaned is None:
            raise _Invalid()
        br = _BitReader(cleaned)
        for _ in range(expected_mcus):
            for h, v, tdc, tac in mcu_comps:
                for _ in range(h * v):
                    self._decode_block(br, tdc, tac)
        # exactness: after the last MCU only the encoder's final partial byte
        # and/or zero fill up to the cluster boundary may remain; any other
        # leftover entropy bytes mean foreign data was concatenated.
        if br.i < len(cleaned) - 1 and any(cleaned[br.i + 1:]):
            raise _Invalid()
        return True

    @staticmethod
    def _parse_dht(seg, dht):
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
            if k != total:
                raise _Invalid()
            dht[(tc, th)] = table

    @staticmethod
    def _parse_sof(seg):
        height = int.from_bytes(seg[1:3], "big")
        width = int.from_bytes(seg[3:5], "big")
        n = seg[5]
        comps = []
        for c in range(n):
            cid = seg[6 + c * 3]
            hv = seg[7 + c * 3]
            comps.append((cid, hv >> 4, hv & 0x0F))
        return height, width, comps

    @staticmethod
    def _parse_sos(seg):
        n = seg[0]
        comps = []
        for c in range(n):
            cid = seg[1 + c * 2]
            b = seg[2 + c * 2]
            comps.append((cid, b >> 4, b & 0x0F))
        return comps

    @staticmethod
    def _clean_scan(d, start, end):
        """Strip byte stuffing (FF00) and restart markers from the scan."""
        out = bytearray()
        i = start
        while i < end:
            b = d[i]
            if b == 0xFF:
                n = d[i + 1]
                if n == 0x00:
                    out.append(0xFF)
                    i += 2
                    continue
                if 0xD0 <= n <= 0xD7:       # RSTn: byte-aligned, just dropped
                    i += 2
                    continue
                return None                 # unexpected marker in scan
            out.append(b)
            i += 1
        return bytes(out)

    def _decode_block(self, br, dc_table, ac_table):
        # DC coefficient
        s = self._huff_symbol(br, dc_table) & 0x0F
        if s:
            self._skip_bits(br, s)
        # AC coefficients: k = number of AC coefficients decoded so far.
        # IMPORTANT: when the 63rd (last) AC coefficient is present, the
        # encoder emits NO EOB — the block simply ends.
        k = 0
        while k < 63:
            sym = self._huff_symbol(br, ac_table)
            r, s2 = sym >> 4, sym & 0x0F
            if r == 0 and s2 == 0:
                return                      # EOB
            if r == 15 and s2 == 0:         # ZRL: run of 16 zeros
                k += 16
                if k > 63:
                    raise _Invalid()
                if k == 63:
                    return
                continue
            k += r + 1
            if k > 63:
                raise _Invalid()
            if s2 == 0:
                raise _Invalid()            # illegal AC symbol
            self._skip_bits(br, s2)
            if k == 63:
                return                      # last AC coefficient: block ends
        return

    @staticmethod
    def _huff_symbol(br, table):
        code = 0
        for length in range(1, 17):
            code = (code << 1) | br.read_bit()
            sym = table.get((length, code))
            if sym is not None:
                return sym
        raise _Invalid()                    # invalid codeword -> sync lost

    @staticmethod
    def _skip_bits(br, n):
        for _ in range(n):
            br.read_bit()

    # ---- Level 2b: image continuity metric ----------------------
    def continuity_score(self, img):
        """Mean Edge Difference style metric (FileCarving.pptx, slide 41):
        mean absolute intensity difference between horizontally and
        vertically adjacent pixels of the decoded image. A correctly
        reassembled photograph is spatially smooth; a candidate assembled
        from mismatched fragments shows seams and noise, i.e. a higher
        total variation. Lower is better."""
        self.stats.continuity_tests += 1
        try:
            import numpy as np
            g = np.asarray(img.convert("L"), dtype=np.float32)
            dh = float(np.abs(np.diff(g, axis=1)).mean())
            dv = float(np.abs(np.diff(g, axis=0)).mean())
            return dh + dv
        except Exception:
            return None
