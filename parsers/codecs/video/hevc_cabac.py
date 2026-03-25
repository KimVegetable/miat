from bitstring import ReadError

from .cabac_tables import range_tab_lps, trans_idx_lps, trans_idx_mps


class ContextModel:
    """
    HEVC CABAC context model.

    Stores (pStateIdx, valMPS) and supports updates on MPS/LPS events per Table 9-53.
    """

    __slots__ = ("pstate", "mps")

    def __init__(self, pstate: int = 32, mps: int = 0):
        # pstate: 0..63, mps: 0 or 1
        if pstate < 0:
            pstate = 0
        if pstate > 63:
            pstate = 63
        self.pstate = int(pstate)
        self.mps = 1 if mps else 0

    def update_mps(self):
        self.pstate = trans_idx_mps[self.pstate]

    def update_lps(self):
        # Toggle MPS if pstate == 0 (Table 9-53 note)
        if self.pstate == 0:
            self.mps ^= 1
        self.pstate = trans_idx_lps[self.pstate]


class CabacDecoder:
    """
    HEVC CABAC binary arithmetic decoder.

    The implementation follows the conceptual algorithm: maintains `range` (codIRange)
    and `value` (codIOffset) and renormalizes while consuming input bits from BitStream.
    """

    __slots__ = ("bs", "range", "value")

    def __init__(self, bs):
        self.bs = bs
        # As per HEVC, initialize range to 510 and prefetch 9 bits into value.
        self.range = 510
        self.value = 0
        self._init_value()

    def _read_bit(self) -> int:
        # Read one bit from the bitstream; returns 0 when past end-of-stream.
        if self.bs.pos < self.bs.len:
            try:
                return self.bs.read('uint:1')
            except ReadError:
                return 0
        return 0

    def _init_value(self):
        # Prefetch 9 bits as initial value per common CABAC bootstrap.
        # When not enough bits, missing bits are treated as zero.
        self.value = 0
        for _ in range(9):
            self.value = (self.value << 1) | self._read_bit()

    def _renorm(self):
        # Renormalize when range < 256 by left-shifting range and value.
        while self.range < 256:
            self.range <<= 1
            self.value = (self.value << 1) | self._read_bit()

    def decode_bin(self, ctx: ContextModel) -> int:
        # Compute qRangeIdx from the upper bits of range (2 MSBs of range>>6)
        q_range_idx = (self.range >> 6) & 0x03
        pstate = ctx.pstate
        range_lps = range_tab_lps[pstate][q_range_idx]
        range_mps = self.range - range_lps

        if self.value < range_mps:
            # MPS path
            self.range = range_mps
            ctx.update_mps()
            self._renorm()
            return ctx.mps
        else:
            # LPS path
            self.value -= range_mps
            self.range = range_lps
            bin_val = 1 - ctx.mps
            ctx.update_lps()
            self._renorm()
            return bin_val

    def decode_bypass(self) -> int:
        # Bypass decoding (EP bins)
        self.value = (self.value << 1) | self._read_bit()
        if self.value >= self.range:
            self.value -= self.range
            return 1
        return 0

    def decode_terminate(self) -> int:
        # Terminating bin decoding
        range_mps = self.range - 2
        if self.value >= range_mps:
            return 1
        self.range = range_mps
        self._renorm()
        return 0

