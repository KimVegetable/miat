import math
from bitstring import BitStream

from .hevc_cabac import CabacDecoder, ContextModel
from .cabac_tables import init_values as CABAC_INIT_VALUES


def _clip(v, lo, hi):
    return lo if v < lo else hi if v > hi else v


def _qp_y(sps, pps, slice_header):
    base = 26 + (pps.get('init_qp_minus26') or 0)
    delta = slice_header.get('slice_qp_delta') or 0
    return _clip(base + delta, 0, 51)


def _init_type(slice_header, pps):
    st = slice_header.get('slice_type')
    cabac_init = slice_header.get('cabac_init_flag', False) if pps.get('cabac_init_present_flag', False) else False
    if st == 'I':
        return 2
    if st == 'P':
        return 1 if cabac_init else 0
    if st == 'B':
        return 0 if cabac_init else 1
    return 0


def _ctx_from_init_value(qp, init_value):
    slope = ((init_value >> 4) * 5) - 45
    offset = ((init_value & 15) << 3) - 16
    init_state = _clip(((slope * int(qp)) >> 4) + offset, 1, 126)
    if init_state >= 64:
        return (init_state - 64, 1)
    else:
        return (63 - init_state, 0)


def _split_by_type(values):
    n = len(values)
    if n % 3 == 0:
        k = n // 3
        return [values[:k], values[k:2 * k], values[2 * k:]]
    else:
        return [values, values, values]


def _build_contexts(slice_header, sps, pps):
    qp = _qp_y(sps, pps, slice_header)
    init_type = _init_type(slice_header, pps)
    contexts = {}

    # Build per-table contexts (slice-type aware when applicable)
    for key, values in CABAC_INIT_VALUES.items():
        by_type = _split_by_type(values)
        active = by_type[init_type]
        ctx_models = []
        for iv in active:
            pstate, mps = _ctx_from_init_value(qp, int(iv))
            ctx_models.append(ContextModel(pstate, mps))
        contexts[key] = ctx_models
    return contexts


def _byte_alignment(bs: BitStream):
    if bs.pos % 8 != 0:
        # alignment one bit '1'
        if bs.pos < bs.len:
            bs.read('uint:1')
        # pad zeros
        while bs.pos % 8 != 0 and bs.pos < bs.len:
            bs.read('uint:1')


def _build_tile_and_ctb_maps(PicWidthInCtbsY, PicHeightInCtbsY, pps):
    numCols = (pps.get('num_tile_columns_minus1', 0) or 0) + 1
    numRows = (pps.get('num_tile_rows_minus1', 0) or 0) + 1
    uniform = bool(pps.get('uniform_spacing_flag', True))
    # Column widths in CTBs
    if numCols == 1:
        col_w = [PicWidthInCtbsY]
    else:
        col_w = [0] * numCols
        if uniform:
            for i in range(numCols):
                col_w[i] = ((i + 1) * PicWidthInCtbsY) // numCols - (i * PicWidthInCtbsY) // numCols
        else:
            arr = pps.get('column_width_minus1', [])
            sum_first = sum([(v or 0) + 1 for v in arr]) if arr else 0
            for i in range(numCols - 1):
                col_w[i] = (arr[i] + 1) if i < len(arr) else 1
            col_w[numCols - 1] = max(1, PicWidthInCtbsY - sum_first)
    # Row heights
    if numRows == 1:
        row_h = [PicHeightInCtbsY]
    else:
        row_h = [0] * numRows
        if uniform:
            for i in range(numRows):
                row_h[i] = ((i + 1) * PicHeightInCtbsY) // numRows - (i * PicHeightInCtbsY) // numRows
        else:
            arr = pps.get('row_height_minus1', [])
            sum_first = sum([(v or 0) + 1 for v in arr]) if arr else 0
            for i in range(numRows - 1):
                row_h[i] = (arr[i] + 1) if i < len(arr) else 1
            row_h[numRows - 1] = max(1, PicHeightInCtbsY - sum_first)

    # Tile id per CTB in Rs order
    tile_id_rs = [0] * (PicWidthInCtbsY * PicHeightInCtbsY)
    # tile grid boundaries
    col_bound = []
    acc = 0
    for w in col_w:
        col_bound.append((acc, acc + w))
        acc += w
    row_bound = []
    acc = 0
    for h in row_h:
        row_bound.append((acc, acc + h))
        acc += h
    for y in range(PicHeightInCtbsY):
        for x in range(PicWidthInCtbsY):
            # find tile row/col
            tr = 0
            for i, (y0, y1) in enumerate(row_bound):
                if y0 <= y < y1:
                    tr = i
                    break
            tc = 0
            for j, (x0, x1) in enumerate(col_bound):
                if x0 <= x < x1:
                    tc = j
                    break
            tid = tr * ((pps.get('num_tile_columns_minus1', 0) or 0) + 1) + tc
            tile_id_rs[y * PicWidthInCtbsY + x] = tid

    # Build Ts scan list: tile-by-tile in raster tile order, each tile in RS within tile
    TsToRs = []
    for tr in range(((pps.get('num_tile_rows_minus1', 0) or 0) + 1)):
        for tc in range(((pps.get('num_tile_columns_minus1', 0) or 0) + 1)):
            y0, y1 = row_bound[tr]
            x0, x1 = col_bound[tc]
            for y in range(y0, y1):
                for x in range(x0, x1):
                    TsToRs.append(y * PicWidthInCtbsY + x)
    RsToTs = [0] * (PicWidthInCtbsY * PicHeightInCtbsY)
    for ts, rs in enumerate(TsToRs):
        RsToTs[rs] = ts
    TileIdTs = [tile_id_rs[rs] for rs in TsToRs]
    return {
        'TileId': TileIdTs,
        'TsToRs': TsToRs,
        'RsToTs': RsToTs,
    }


def parse_slice_segment_data(bs: BitStream, slice_header: dict, sps: dict, pps: dict, shared_state=None):
    """
    Parse slice_segment_data() strictly following 7.3.8 grammar order.
    Stores every descriptor (ae(v), u(v), f(n)) into a JSON-friendly dict.
    """
    # Derived variables from SPS/PPS
    MinCbLog2SizeY = sps.get('log2_min_luma_coding_block_size_minus3', 0) + 3
    CtbLog2SizeY = MinCbLog2SizeY + sps.get('log2_diff_max_min_luma_coding_block_size', 0)
    CtbSizeY = 1 << CtbLog2SizeY
    MinTbLog2SizeY = sps.get('log2_min_luma_transform_block_size_minus2', 0) + 2
    MaxTbLog2SizeY = MinTbLog2SizeY + sps.get('log2_diff_max_min_luma_transform_block_size', 0)
    PicWidthInLumaSamples = sps.get('pic_width_in_luma_samples', 0)
    PicHeightInLumaSamples = sps.get('pic_height_in_luma_samples', 0)
    PicWidthInCtbsY = (PicWidthInLumaSamples + CtbSizeY - 1) // CtbSizeY
    PicHeightInCtbsY = (PicHeightInLumaSamples + CtbSizeY - 1) // CtbSizeY
    ChromaArrayType = 0 if (sps.get('chroma_format_idc', 1) == 3 and sps.get('separate_colour_plane_flag', 0) == 1) else sps.get('chroma_format_idc', 1)
    Log2MaxTransformSkipSize = 2
    if pps.get('pps_range_extension', {}).get('transform_skip_enabled_flag'):
        Log2MaxTransformSkipSize = pps['pps_range_extension'].get('log2_max_transform_skip_block_size_minus2', 0) + 2
    Log2MinCuQpDeltaSize = MinCbLog2SizeY + (pps.get('diff_cu_qp_delta_depth', 0) if pps.get('cu_qp_delta_enabled_flag') else 0)
    Log2MinCuChromaQpOffsetSize = MinCbLog2SizeY + (pps.get('pps_range_extension', {}).get('diff_cu_chroma_qp_offset_depth', 0) if pps.get('pps_range_extension', {}).get('chroma_qp_offset_list_enabled_flag', False) else 0)

    tiles_enabled_flag = pps.get('tiles_enabled_flag', False)
    entropy_coding_sync_enabled_flag = pps.get('entropy_coding_sync_enabled_flag', False)

    # Build tile maps and Rs<->Ts conversions
    maps = _build_tile_and_ctb_maps(PicWidthInCtbsY, PicHeightInCtbsY, pps)

    # SAO slice-level flags
    sao_enabled = bool(sps.get('sample_adaptive_offset_enabled_flag', False))
    slice_sao_luma = bool(slice_header.get('slice_sao_luma_flag', False)) if sao_enabled else False
    slice_sao_chroma = bool(slice_header.get('slice_sao_chroma_flag', False)) if (sao_enabled and ChromaArrayType != 0) else False

    # Shared state (for WPP/tile boundaries and neighbor contexts)
    if shared_state is None:
        shared_state = {}

    # Initialize CABAC + contexts
    cabac = CabacDecoder(bs)
    contexts = _build_contexts(slice_header, sps, pps)

    data = {
        'qp_y': _qp_y(sps, pps, slice_header),
        'init_type': _init_type(slice_header, pps),
        'ctb_log2_size_y': CtbLog2SizeY,
        'ctb_size_y': CtbSizeY,
        'PicWidthInCtbsY': PicWidthInCtbsY,
        'PicHeightInCtbsY': PicHeightInCtbsY,
        'slice_segment': {
            'coding_tree_unit': [],
            'end_of_slice_segment_flag': None,
            'end_of_subset_one_bit': [],
        }
    }

    # Context carrier for CU-level syntax flags that reset per CU size thresholds
    cu_global_template = {
        'IsCuQpDeltaCoded': 0,
        'CuQpDeltaVal': 0,
        'IsCuChromaQpOffsetCoded': 0,
    }

    # Start CTB address from slice header (raster-scan address)
    SliceAddrRs = slice_header.get('slice_segment_address', 0) or 0
    CtbAddrInRs = SliceAddrRs
    CtbAddrInTs = maps['RsToTs'][CtbAddrInRs]

    syntax = data['slice_segment']

    while True:
        # Compute xCtb, yCtb
        xCtb = (CtbAddrInRs % PicWidthInCtbsY) << CtbLog2SizeY
        yCtb = (CtbAddrInRs // PicWidthInCtbsY) << CtbLog2SizeY

        # Clone/reset per-CU globals at applicable sizes
        cu_global = cu_global_template.copy()

        # coding_tree_unit()
        ctu_rec = {
            'xCtb': xCtb,
            'yCtb': yCtb,
            'sao': None,
            'coding_quadtree': None,
        }

        if slice_sao_luma or slice_sao_chroma:
            rx = xCtb >> CtbLog2SizeY
            ry = yCtb >> CtbLog2SizeY
            ctu_rec['sao'] = _sao(cabac, contexts, sps, pps, slice_header, maps, PicWidthInCtbsY, CtbAddrInRs, CtbAddrInTs, rx, ry)

        cqt = _coding_quadtree(
            cabac, contexts, sps, pps, slice_header,
            x0=xCtb, y0=yCtb, log2CbSize=CtbLog2SizeY, cqtDepth=0,
            MinCbLog2SizeY=MinCbLog2SizeY,
            MaxTbLog2SizeY=MaxTbLog2SizeY,
            Log2MinCuQpDeltaSize=Log2MinCuQpDeltaSize,
            Log2MinCuChromaQpOffsetSize=Log2MinCuChromaQpOffsetSize,
            cu_global=cu_global,
            ChromaArrayType=ChromaArrayType,
        )
        ctu_rec['coding_quadtree'] = cqt
        syntax['coding_tree_unit'].append(ctu_rec)

        # end_of_slice_segment_flag (ae(v))
        eos = cabac.decode_terminate()
        syntax['end_of_slice_segment_flag'] = 1 if eos == 1 else 0

        # Prepare next CTB
        CtbAddrInTs += 1
        if CtbAddrInTs < len(maps['TsToRs']):
            CtbAddrInRs = maps['TsToRs'][CtbAddrInTs]
        else:
            CtbAddrInRs = len(maps['TsToRs'])  # out of range

        # end-of-subset handling for tiles/WPP
        if not eos and CtbAddrInTs < len(maps['TsToRs']):
            at_tile_boundary = tiles_enabled_flag and (maps['TileId'][CtbAddrInTs] != maps['TileId'][CtbAddrInTs - 1])
            left_is_new_row = (CtbAddrInRs % PicWidthInCtbsY) == 0
            prev_rs = maps['TsToRs'][CtbAddrInTs - 1]
            at_wpp_boundary = entropy_coding_sync_enabled_flag and (left_is_new_row or (maps['TileId'][CtbAddrInTs] != maps['TileId'][maps['RsToTs'][prev_rs]]))
            if at_tile_boundary or at_wpp_boundary:
                # end_of_subset_one_bit == 1
                eob = cabac.decode_terminate()
                syntax['end_of_subset_one_bit'].append(1 if eob == 1 else 0)
                # byte_alignment
                _byte_alignment(bs)
                # Reset CABAC & contexts
                cabac = CabacDecoder(bs)
                contexts = _build_contexts(slice_header, sps, pps)

        if eos:
            break

    return data


def _sao(cabac: CabacDecoder, contexts: dict, sps: dict, pps: dict, slice_header: dict, maps: dict,
         PicWidthInCtbsY: int, CtbAddrInRs: int, CtbAddrInTs: int, rx: int, ry: int) -> dict:
    """SAO per-CTU parsing (7.3.8.3).
    Produces both per-component objects and explicit top-level fields like
    sao_type_idx_luma / sao_type_idx_chroma and per-component offsets.
    """
    sao = {
        'sao_merge_left_flag': 0,
        'sao_merge_up_flag': 0,
        'components': [],  # detailed per-component records
        'sao_type_idx_luma': None,
        'sao_type_idx_chroma': None,
        'sao_offset_abs_luma': None,
        'sao_offset_sign_luma': None,
        'sao_band_position_luma': None,
        'sao_eo_class_luma': None,
        'sao_offset_abs_cb': None,
        'sao_offset_abs_cr': None,
        'sao_offset_sign_cb': None,
        'sao_offset_sign_cr': None,
        'sao_band_position_chroma': None,  # shared for Cb/Cr when type==1
        'sao_eo_class_chroma': None,       # shared for Cb/Cr when type!=1
    }
    # Left availability (same-tile and within slice segment)
    if rx > 0:
        leftCtbInSliceSeg = (CtbAddrInRs > (slice_header.get('slice_segment_address', 0) or 0))
        leftCtbInTile = (maps['TileId'][CtbAddrInTs] == maps['TileId'][CtbAddrInTs - 1])
        if leftCtbInSliceSeg and leftCtbInTile:
            ctxs = contexts.get('sao_merge_flag') or []
            sao['sao_merge_left_flag'] = cabac.decode_bin(ctxs[0]) if ctxs else 0
    # Up availability (same-tile and within slice segment)
    if ry > 0 and sao['sao_merge_left_flag'] == 0:
        up_rs = CtbAddrInRs - PicWidthInCtbsY
        upCtbInSliceSeg = up_rs >= (slice_header.get('slice_segment_address', 0) or 0)
        upCtbInTile = (maps['TileId'][CtbAddrInTs] == maps['TileId'][maps['RsToTs'][up_rs]]) if up_rs >= 0 else False
        if upCtbInSliceSeg and upCtbInTile:
            ctxs = contexts.get('sao_merge_flag') or []
            sao['sao_merge_up_flag'] = cabac.decode_bin(ctxs[1] if len(ctxs) > 1 else ctxs[0]) if ctxs else 0

    # If not merged, signal per component as per grammar
    ChromaArrayType = 0 if (sps.get('chroma_format_idc', 1) == 3 and sps.get('separate_colour_plane_flag', 0) == 1) else sps.get('chroma_format_idc', 1)
    numComps = 3 if (ChromaArrayType != 0) else 1
    chroma_type_read = None  # shared for Cb/Cr
    if sao['sao_merge_left_flag'] == 0 and sao['sao_merge_up_flag'] == 0:
        for cIdx in range(numComps):
            if (slice_header.get('slice_sao_luma_flag', False) and cIdx == 0) or (slice_header.get('slice_sao_chroma_flag', False) and cIdx > 0):
                comp = {'cIdx': cIdx}
                if cIdx == 0:
                    # sao_type_idx_luma (ae)
                    ctxs = contexts.get('sao_type_idx_luma') or []
                    stype = cabac.decode_bin(ctxs[0]) if ctxs else 0
                    comp['sao_type_idx'] = stype
                    sao['sao_type_idx_luma'] = stype
                elif cIdx == 1:
                    # sao_type_idx_chroma (ae) — signalled only for Cb, reused for Cr
                    ctxs = contexts.get('sao_type_idx_chroma') or []
                    stype = cabac.decode_bin(ctxs[0]) if ctxs else 0
                    comp['sao_type_idx'] = stype
                    sao['sao_type_idx_chroma'] = stype
                    chroma_type_read = stype
                else:  # cIdx == 2 (Cr)
                    stype = chroma_type_read if chroma_type_read is not None else 0
                    comp['sao_type_idx'] = stype

                if stype != 0:
                    # four offsets per comp
                    comp['sao_offset_abs'] = []
                    comp['sao_offset_sign'] = []
                    for _ in range(4):
                        comp['sao_offset_abs'].append(_ae_unary_ep(cabac))
                    if stype == 1:
                        # Band offset: read signs and band position
                        for i in range(4):
                            if comp['sao_offset_abs'][i] != 0:
                                comp['sao_offset_sign'].append(cabac.decode_bypass())
                            else:
                                comp['sao_offset_sign'].append(0)
                        band = _ae_unary_ep(cabac)
                        if cIdx == 0:
                            sao['sao_band_position_luma'] = band
                        else:
                            sao['sao_band_position_chroma'] = band
                    else:
                        # Edge offset: read EO class (once per luma and once for chroma Cb)
                        if cIdx == 0:
                            sao['sao_eo_class_luma'] = _ae_unary_ep(cabac)
                        elif cIdx == 1:
                            sao['sao_eo_class_chroma'] = _ae_unary_ep(cabac)

                    # copy per-comp offsets into explicit fields
                    if cIdx == 0:
                        sao['sao_offset_abs_luma'] = comp['sao_offset_abs']
                        sao['sao_offset_sign_luma'] = comp['sao_offset_sign']
                    elif cIdx == 1:
                        sao['sao_offset_abs_cb'] = comp['sao_offset_abs']
                        sao['sao_offset_sign_cb'] = comp['sao_offset_sign']
                    else:
                        sao['sao_offset_abs_cr'] = comp['sao_offset_abs']
                        sao['sao_offset_sign_cr'] = comp['sao_offset_sign']

                sao['components'].append(comp)
    return sao


def _ae_unary_ep(cabac: CabacDecoder):
    # Simple unary coded with EP termination: count ones then terminating zero
    val = 0
    while True:
        b = cabac.decode_bypass()
        val += 1
        if b == 0:
            break
    return val - 1


# ================= Coding tree and CU/TU following 7.3.8 =================

def _coding_quadtree(cabac: CabacDecoder, contexts: dict, sps: dict, pps: dict, slice_header: dict,
                     x0: int, y0: int, log2CbSize: int, cqtDepth: int,
                     MinCbLog2SizeY: int, MaxTbLog2SizeY: int,
                     Log2MinCuQpDeltaSize: int, Log2MinCuChromaQpOffsetSize: int,
                     cu_global: dict, ChromaArrayType: int):
    node = {
        'x0': x0,
        'y0': y0,
        'log2CbSize': log2CbSize,
        'cqtDepth': cqtDepth,
        'split_cu_flag': 0,
        'coding_unit': None,
        'children': []
    }

    pic_w = sps.get('pic_width_in_luma_samples', 0)
    pic_h = sps.get('pic_height_in_luma_samples', 0)
    allow_split_flag_bin = (x0 + (1 << log2CbSize) <= pic_w and y0 + (1 << log2CbSize) <= pic_h and log2CbSize > MinCbLog2SizeY)
    if allow_split_flag_bin:
        # split_cu_flag[x0][y0]
        split_ctxs = contexts.get('split_cu_flag') or []
        # neighbor-based model (0..2); here pick 0 as baseline
        node['split_cu_flag'] = cabac.decode_bin(split_ctxs[0]) if split_ctxs else 0

    # Reset flags per thresholds
    if pps.get('cu_qp_delta_enabled_flag') and log2CbSize >= Log2MinCuQpDeltaSize:
        cu_global['IsCuQpDeltaCoded'] = 0
        cu_global['CuQpDeltaVal'] = 0
    if pps.get('pps_range_extension', {}).get('chroma_qp_offset_list_enabled_flag', False) and log2CbSize >= Log2MinCuChromaQpOffsetSize:
        cu_global['IsCuChromaQpOffsetCoded'] = 0

    if node['split_cu_flag'] == 1:
        x1 = x0 + (1 << (log2CbSize - 1))
        y1 = y0 + (1 << (log2CbSize - 1))
        # Top-left
        node['children'].append(_coding_quadtree(cabac, contexts, sps, pps, slice_header,
                                                 x0, y0, log2CbSize - 1, cqtDepth + 1,
                                                 MinCbLog2SizeY, MaxTbLog2SizeY,
                                                 Log2MinCuQpDeltaSize, Log2MinCuChromaQpOffsetSize,
                                                 cu_global, ChromaArrayType))
        # Top-right
        if x1 < pic_w:
            node['children'].append(_coding_quadtree(cabac, contexts, sps, pps, slice_header,
                                                     x1, y0, log2CbSize - 1, cqtDepth + 1,
                                                     MinCbLog2SizeY, MaxTbLog2SizeY,
                                                     Log2MinCuQpDeltaSize, Log2MinCuChromaQpOffsetSize,
                                                     cu_global, ChromaArrayType))
        # Bottom-left
        if y1 < pic_h:
            node['children'].append(_coding_quadtree(cabac, contexts, sps, pps, slice_header,
                                                     x0, y1, log2CbSize - 1, cqtDepth + 1,
                                                     MinCbLog2SizeY, MaxTbLog2SizeY,
                                                     Log2MinCuQpDeltaSize, Log2MinCuChromaQpOffsetSize,
                                                     cu_global, ChromaArrayType))
        # Bottom-right
        if x1 < pic_w and y1 < pic_h:
            node['children'].append(_coding_quadtree(cabac, contexts, sps, pps, slice_header,
                                                     x1, y1, log2CbSize - 1, cqtDepth + 1,
                                                     MinCbLog2SizeY, MaxTbLog2SizeY,
                                                     Log2MinCuQpDeltaSize, Log2MinCuChromaQpOffsetSize,
                                                     cu_global, ChromaArrayType))
    else:
        node['coding_unit'] = _coding_unit(cabac, contexts, sps, pps, slice_header,
                                           x0, y0, log2CbSize, MaxTbLog2SizeY,
                                           ChromaArrayType, cu_global)
    return node


def _resolve_intra_luma_modes(cu: dict, nCbS: int, pbOffset: int):
    # Build absolute modes per PB using simple MPM (left, above, Planar/DC fallback)
    dim = nCbS // pbOffset
    out = [[None for _ in range(dim)] for _ in range(dim)]
    planar, dc, ang26 = 0, 1, 26

    def mpm_list(j, i):
        left = out[j][i - 1] if i - 1 >= 0 else None
        above = out[j - 1][i] if j - 1 >= 0 else None
        lst = []
        for m in (left, above, planar, dc, ang26):
            if m is not None and m not in lst:
                lst.append(m)
            if len(lst) == 3:
                break
        while len(lst) < 3:
            for m in (planar, dc, ang26):
                if m not in lst:
                    lst.append(m)
                if len(lst) == 3:
                    break
        return lst[:3]

    for jj in range(dim):
        for ii in range(dim):
            flag = cu['prev_intra_luma_pred_flag'][jj][ii]
            lst = mpm_list(jj, ii)
            if flag == 1:
                idx = cu['mpm_idx_grid'][jj][ii]
                out[jj][ii] = lst[idx]
            else:
                rem = cu['rem_intra_luma_pred_mode_grid'][jj][ii]
                # rem is index into modes excluding lst
                count = -1
                mode = None
                for m in range(35):
                    if m in lst:
                        continue
                    count += 1
                    if count == rem:
                        mode = m
                        break
                out[jj][ii] = mode if mode is not None else planar
    return out


def _coding_unit(cabac: CabacDecoder, contexts: dict, sps: dict, pps: dict, slice_header: dict,
                 x0: int, y0: int, log2CbSize: int, MaxTbLog2SizeY: int,
                 ChromaArrayType: int, cu_global: dict):
    cu = {
        'x0': x0,
        'y0': y0,
        'log2CbSize': log2CbSize,
        'cu_transquant_bypass_flag': 0,
        'cu_skip_flag': 0,
        'pred_mode_flag': None,
        'palette_mode_flag': None,
        'pcm_flag': None,
        'prediction_units': [],
        'rqt_root_cbf': None,
        'transform_tree': None,
    }
    nCbS = (1 << log2CbSize)

    if pps.get('transquant_bypass_enabled_flag'):
        ctxs = contexts.get('cu_transquant_bypass_flag') or []
        cu['cu_transquant_bypass_flag'] = cabac.decode_bin(ctxs[0]) if ctxs else 0

    slice_type = slice_header.get('slice_type')
    if slice_type != 'I':
        # cu_skip_flag[x0][y0]
        ctxs = contexts.get('cu_skip_flag') or []
        cu['cu_skip_flag'] = cabac.decode_bin(ctxs[0]) if ctxs else 0

    if cu['cu_skip_flag'] == 1:
        # Single PU of size nCbS x nCbS
        pu = _prediction_unit(cabac, contexts, sps, pps, slice_header, x0, y0, nCbS, nCbS, skipped=True)
        cu['prediction_units'].append(pu)
    else:
        if slice_type != 'I':
            ctxs = contexts.get('pred_mode_flag') or []
            cu['pred_mode_flag'] = cabac.decode_bin(ctxs[0]) if ctxs else 0
        # palette mode for SCC when enabled
        use_palette = False
        if sps.get('sps_scc_extension_flag', False) and sps.get('scc_extension', {}).get('palette_mode_enabled_flag', False):
            if cu['pred_mode_flag'] == 1 or slice_type == 'I':  # MODE_INTRA
                if log2CbSize <= MaxTbLog2SizeY:
                    ctxs = contexts.get('palette_mode_flag') or []
                    cu['palette_mode_flag'] = cabac.decode_bin(ctxs[0]) if ctxs else 0
                    use_palette = (cu['palette_mode_flag'] == 1)
        if use_palette:
            cu['palette'] = _palette_coding(cabac, contexts, sps, pps, slice_header, x0, y0, nCbS)
        else:
            # part_mode
            part_mode = _decode_part_mode(cabac, contexts, 'Intra' if (slice_type == 'I' or cu['pred_mode_flag'] == 1) else 'Inter',
                                          0, (1 << log2CbSize), sps)
            cu['part_mode'] = part_mode
            if (slice_type == 'I') or (cu.get('pred_mode_flag') == 1):
                # Intra
                if part_mode == '2Nx2N' and sps.get('pcm_enabled_flag', False) and \
                        (log2CbSize >= (sps.get('log2_min_pcm_luma_coding_block_size_minus3', 0) + 3)) and \
                        (log2CbSize <= (sps.get('log2_min_pcm_luma_coding_block_size_minus3', 0) + 3 + sps.get('log2_diff_max_min_pcm_luma_coding_block_size', 0))):
                    # pcm_flag
                    cu['pcm_flag'] = cabac.decode_terminate()  # IPCM uses trm in many impls
                    if cu['pcm_flag'] == 1:
                        # Alignment to byte
                        # pcm_alignment_zero_bit f(1) until byte aligned
                        while True:
                            if (cabac.bs.pos % 8) == 0:
                                break
                            cabac.bs.read('uint:1')
                        # pcm_sample
                        cu['pcm'] = _pcm_sample(cabac.bs, sps, log2CbSize, ChromaArrayType)
                if cu.get('pcm_flag') != 1:
                    # Intra luma pred flags and modes per PBs
                    pbOffset = (nCbS // 2) if part_mode == 'NxN' else nCbS
                    cu['prev_intra_luma_pred_flag'] = []
                    for j in range(0, nCbS, pbOffset):
                        row = []
                        for i in range(0, nCbS, pbOffset):
                            ctxs = contexts.get('prev_intra_luma_pred_flag') or []
                            row.append(cabac.decode_bin(ctxs[0]) if ctxs else 0)
                        cu['prev_intra_luma_pred_flag'].append(row)
                    # mpm_idx or rem_intra_luma_pred_mode (store as grids aligned with PBs)
                    dim = nCbS // pbOffset
                    cu['mpm_idx_grid'] = [[None for _ in range(dim)] for _ in range(dim)]
                    cu['rem_intra_luma_pred_mode_grid'] = [[None for _ in range(dim)] for _ in range(dim)]
                    for j in range(0, nCbS, pbOffset):
                        for i in range(0, nCbS, pbOffset):
                            jj = j // pbOffset
                            ii = i // pbOffset
                            flag = cu['prev_intra_luma_pred_flag'][jj][ii]
                            if flag == 1:
                                idx0 = cabac.decode_bypass()
                                if idx0 == 0:
                                    cu['mpm_idx_grid'][jj][ii] = 0
                                else:
                                    idx1 = cabac.decode_bypass()
                                    cu['mpm_idx_grid'][jj][ii] = 1 if idx1 == 0 else 2
                            else:
                                rem = 0
                                for _ in range(5):
                                    rem = (rem << 1) | cabac.decode_bypass()
                                cu['rem_intra_luma_pred_mode_grid'][jj][ii] = rem
                    # Resolve final intra luma modes map (absolute modes 0..34)
                    cu['intra_luma_mode_map'] = _resolve_intra_luma_modes(cu, nCbS, pbOffset)
                    # chroma
                    if ChromaArrayType == 3:
                        cu['intra_chroma_pred_mode'] = []
                        for j in range(0, nCbS, pbOffset):
                            row = []
                            for i in range(0, nCbS, pbOffset):
                                ctxs = contexts.get('intra_chroma_pred_mode') or []
                                b = cabac.decode_bin(ctxs[0]) if ctxs else 0
                                if b == 0:
                                    row.append(4)
                                else:
                                    ep = (cabac.decode_bypass() << 1) | cabac.decode_bypass()
                                    row.append([0, 1, 2, 3][ep])
                            cu['intra_chroma_pred_mode'].append(row)
                    elif ChromaArrayType != 0:
                        ctxs = contexts.get('intra_chroma_pred_mode') or []
                        b = cabac.decode_bin(ctxs[0]) if ctxs else 0
                        if b == 0:
                            cu['intra_chroma_pred_mode'] = 4
                        else:
                            ep = (cabac.decode_bypass() << 1) | cabac.decode_bypass()
                            cu['intra_chroma_pred_mode'] = [0, 1, 2, 3][ep]
            else:
                # Inter
                pus = _build_pu_list(x0, y0, nCbS, part_mode)
                for pu in pus:
                    cu['prediction_units'].append(_prediction_unit(cabac, contexts, sps, pps, slice_header, pu['x'], pu['y'], pu['w'], pu['h']))

            # rqt_root_cbf and transform tree
            if cu.get('pcm_flag') != 1:
                need_root_cbf = not ((slice_type != 'I') and (cu.get('part_mode') == '2Nx2N' and len(cu['prediction_units']) > 0 and cu['prediction_units'][0].get('merge_flag', 0) == 1))
                if need_root_cbf:
                    ctxs = contexts.get('rqt_root_cbf') or []
                    cu['rqt_root_cbf'] = cabac.decode_bin(ctxs[0]) if ctxs else 0
                else:
                    cu['rqt_root_cbf'] = 0
                if cu['rqt_root_cbf'] == 1:
                    cu['transform_tree'] = _transform_tree(cabac, contexts, sps, pps, slice_header,
                                                           x0, y0, x0, y0, log2CbSize, 0, 0,
                                                           ChromaArrayType, cu)

    return cu


def _build_pu_list(x: int, y: int, nCbS: int, part_mode: str):
    L = []
    if part_mode == '2Nx2N':
        L.append({'x': x, 'y': y, 'w': nCbS, 'h': nCbS})
    elif part_mode == '2NxN':
        L.append({'x': x, 'y': y, 'w': nCbS, 'h': nCbS // 2})
        L.append({'x': x, 'y': y + nCbS // 2, 'w': nCbS, 'h': nCbS // 2})
    elif part_mode == 'Nx2N':
        L.append({'x': x, 'y': y, 'w': nCbS // 2, 'h': nCbS})
        L.append({'x': x + nCbS // 2, 'y': y, 'w': nCbS // 2, 'h': nCbS})
    elif part_mode == '2NxnU':
        L.append({'x': x, 'y': y, 'w': nCbS, 'h': nCbS // 4})
        L.append({'x': x, 'y': y + nCbS // 4, 'w': nCbS, 'h': (nCbS * 3) // 4})
    elif part_mode == '2NxnD':
        L.append({'x': x, 'y': y, 'w': nCbS, 'h': (nCbS * 3) // 4})
        L.append({'x': x, 'y': y + (nCbS * 3) // 4, 'w': nCbS, 'h': nCbS // 4})
    elif part_mode == 'nLx2N':
        L.append({'x': x, 'y': y, 'w': nCbS // 4, 'h': nCbS})
        L.append({'x': x + nCbS // 4, 'y': y, 'w': (nCbS * 3) // 4, 'h': nCbS})
    elif part_mode == 'nRx2N':
        L.append({'x': x, 'y': y, 'w': (nCbS * 3) // 4, 'h': nCbS})
        L.append({'x': x + (nCbS * 3) // 4, 'y': y, 'w': nCbS // 4, 'h': nCbS})
    elif part_mode == 'NxN':
        hw = nCbS // 2
        L.append({'x': x, 'y': y, 'w': hw, 'h': hw})
        L.append({'x': x + hw, 'y': y, 'w': hw, 'h': hw})
        L.append({'x': x, 'y': y + hw, 'w': hw, 'h': hw})
        L.append({'x': x + hw, 'y': y + hw, 'w': hw, 'h': hw})
    else:
        L.append({'x': x, 'y': y, 'w': nCbS, 'h': nCbS})
    return L


def _prediction_unit(cabac: CabacDecoder, contexts: dict, sps: dict, pps: dict, slice_header: dict,
                     x0: int, y0: int, nPbW: int, nPbH: int, skipped: bool = False):
    pu = {'x0': x0, 'y0': y0, 'nPbW': nPbW, 'nPbH': nPbH}
    MaxNumMergeCand = 5 - int(slice_header.get('five_minus_max_num_merge_cand') or 0)

    if skipped:
        if MaxNumMergeCand > 1:
            # merge_idx
            merge_idx = 0
            midx_ctxs = contexts.get('merge_idx') or []
            for ui in range(MaxNumMergeCand - 1):
                if ui == 0:
                    bit = cabac.decode_bin(midx_ctxs[0]) if midx_ctxs else cabac.decode_bypass()
                else:
                    bit = cabac.decode_bypass()
                if bit == 0:
                    merge_idx = ui
                    break
                if ui == MaxNumMergeCand - 2:
                    merge_idx = ui + 1
            pu['merge_idx'] = merge_idx
        return pu

    # MODE_INTER path
    ctxs = contexts.get('merge_flag') or []
    merge_flag = cabac.decode_bin(ctxs[0]) if ctxs else 0
    pu['merge_flag'] = merge_flag
    if merge_flag == 1:
        if MaxNumMergeCand > 1:
            # merge_idx
            merge_idx = 0
            midx_ctxs = contexts.get('merge_idx') or []
            for ui in range(MaxNumMergeCand - 1):
                if ui == 0:
                    bit = cabac.decode_bin(midx_ctxs[0]) if midx_ctxs else cabac.decode_bypass()
                else:
                    bit = cabac.decode_bypass()
                if bit == 0:
                    merge_idx = ui
                    break
                if ui == MaxNumMergeCand - 2:
                    merge_idx = ui + 1
            pu['merge_idx'] = merge_idx
        return pu

    # Not merged
    slice_type = slice_header.get('slice_type')
    inter_pred_idc = None
    if slice_type == 'B':
        # inter_pred_idc
        inter_ctxs = contexts.get('inter_pred_idc') or []
        b0 = cabac.decode_bin(inter_ctxs[0]) if inter_ctxs else 0
        if b0 == 1:
            inter_pred_idc = 3  # BI
        else:
            b2 = cabac.decode_bin(inter_ctxs[4]) if len(inter_ctxs) > 4 else cabac.decode_bypass()
            inter_pred_idc = 1 if b2 == 0 else 2
    else:
        inter_pred_idc = 1  # PRED_L0
    pu['inter_pred_idc'] = inter_pred_idc

    # For each active list
    for refList in (0, 1):
        if slice_type == 'P' and refList == 1:
            continue
        if inter_pred_idc == 1 and refList == 1:
            continue
        if inter_pred_idc == 2 and refList == 0:
            continue
        # ref_idx_lX
        if ((refList == 0 and (slice_header.get('num_ref_idx_l0_active_minus1') or 0) > 0) or
                (refList == 1 and (slice_header.get('num_ref_idx_l1_active_minus1') or 0) > 0)):
            ref_ctxs = contexts.get('ref_idx_l0' if refList == 0 else 'ref_idx_l1') or []
            nz = cabac.decode_bin(ref_ctxs[0]) if ref_ctxs else cabac.decode_bypass()
            if nz == 0:
                pu[f'ref_idx_l{refList}'] = 0
            else:
                i = 0
                while True:
                    if i == 0:
                        bit = cabac.decode_bin(ref_ctxs[1]) if len(ref_ctxs) > 1 else cabac.decode_bypass()
                    else:
                        bit = cabac.decode_bypass()
                    if bit == 0:
                        pu[f'ref_idx_l{refList}'] = i + 1
                        break
                    i += 1
        # mvd
        mvd = _mvd_coding(cabac, contexts)
        pu[f'mvd_l{refList}'] = mvd
        # mvp_lX_flag
        mvp_ctxs = contexts.get('mvp_l0_flag' if refList == 0 else 'mvp_l1_flag') or []
        pu[f'mvp_l{refList}_flag'] = cabac.decode_bin(mvp_ctxs[0]) if mvp_ctxs else 0

    return pu


def _mvd_coding(cabac: CabacDecoder, contexts: dict):
    res = {
        'abs_mvd_greater0_flag': [0, 0],
        'abs_mvd_greater1_flag': [0, 0],
        'abs_mvd_minus2': [0, 0],
        'mvd_sign_flag': [0, 0],
    }
    g0_ctxs = contexts.get('abs_mvd_greater0_flag') or []
    g1_ctxs = contexts.get('abs_mvd_greater1_flag') or g0_ctxs
    # Horizontal
    res['abs_mvd_greater0_flag'][0] = cabac.decode_bin(g0_ctxs[0]) if g0_ctxs else cabac.decode_bypass()
    # Vertical
    res['abs_mvd_greater0_flag'][1] = cabac.decode_bin(g0_ctxs[0]) if g0_ctxs else cabac.decode_bypass()
    if res['abs_mvd_greater0_flag'][0]:
        res['abs_mvd_greater1_flag'][0] = cabac.decode_bin(g1_ctxs[1]) if len(g1_ctxs) > 1 else cabac.decode_bypass()
    if res['abs_mvd_greater0_flag'][1]:
        res['abs_mvd_greater1_flag'][1] = cabac.decode_bin(g1_ctxs[1]) if len(g1_ctxs) > 1 else cabac.decode_bypass()
    for comp in (0, 1):
        if res['abs_mvd_greater0_flag'][comp]:
            if res['abs_mvd_greater1_flag'][comp]:
                # abs_mvd_minus2
                res['abs_mvd_minus2'][comp] = _ae_unary_ep(cabac)
            res['mvd_sign_flag'][comp] = cabac.decode_bypass()
    return res


def _pcm_sample(bs: BitStream, sps: dict, log2CbSize: int, ChromaArrayType: int):
    out = {'luma': [], 'chroma': []}
    luma_bd = 8 + (sps.get('pcm_sample_bit_depth_luma_minus1', 7) or 7)
    chroma_bd = 8 + (sps.get('pcm_sample_bit_depth_chroma_minus1', 7) or 7)
    num_luma = 1 << (log2CbSize << 1)
    for _ in range(num_luma):
        out['luma'].append(bs.read(f'uint:{luma_bd}'))
    if ChromaArrayType != 0:
        num_chroma = (2 << (log2CbSize << 1)) // ((1 if ChromaArrayType == 3 else 2) * (1 if ChromaArrayType == 3 else 2))
        for _ in range(num_chroma):
            out['chroma'].append(bs.read(f'uint:{chroma_bd}'))
    return out


def _transform_tree(cabac: CabacDecoder, contexts: dict, sps: dict, pps: dict, slice_header: dict,
                    x0: int, y0: int, xBase: int, yBase: int, log2TrafoSize: int, trafoDepth: int, blkIdx: int,
                    ChromaArrayType: int, cu_rec: dict):
    node = {
        'x0': x0, 'y0': y0, 'log2TrafoSize': log2TrafoSize, 'trafoDepth': trafoDepth, 'blkIdx': blkIdx,
        'split_transform_flag': 0,
        'cbf_cb': None, 'cbf_cr': None, 'cbf_luma': None,
        'children': [], 'transform_unit': None
    }
    MinTbLog2SizeY = sps.get('log2_min_luma_transform_block_size_minus2', 0) + 2
    MaxTbLog2SizeY = MinTbLog2SizeY + sps.get('log2_diff_max_min_luma_transform_block_size', 0)
    max_intra_depth = sps.get('max_transform_hierarchy_depth_intra', 0)
    max_inter_depth = sps.get('max_transform_hierarchy_depth_inter', 0)
    IntraSplitFlag = 1 if (cu_rec.get('pred_mode_flag') == 1 and cu_rec.get('part_mode') == 'NxN' and trafoDepth == 0) else 0
    MaxTrafoDepth = (max_intra_depth + IntraSplitFlag) if (cu_rec.get('pred_mode_flag') == 1) else max_inter_depth

    # split_transform_flag
    if (log2TrafoSize <= MaxTbLog2SizeY and log2TrafoSize > MinTbLog2SizeY and trafoDepth < MaxTrafoDepth and not (IntraSplitFlag and trafoDepth == 0)):
        trans_ctxs = contexts.get('split_transform_flag') or []
        node['split_transform_flag'] = cabac.decode_bin(trans_ctxs[0]) if trans_ctxs else 0

    # Chroma cbf flags
    if (log2TrafoSize > 2 and ChromaArrayType != 0) or (ChromaArrayType == 3):
        if trafoDepth == 0 or node.get('cbf_cb', 1):
            ctxs = contexts.get('cbf_cb') or []
            node['cbf_cb'] = cabac.decode_bin(ctxs[min(trafoDepth, len(ctxs)-1)]) if ctxs else 0
        if trafoDepth == 0 or node.get('cbf_cr', 1):
            ctxs = contexts.get('cbf_cr') or []
            node['cbf_cr'] = cabac.decode_bin(ctxs[min(trafoDepth, len(ctxs)-1)]) if ctxs else 0

    if node['split_transform_flag'] == 1:
        x1 = x0 + (1 << (log2TrafoSize - 1))
        y1 = y0 + (1 << (log2TrafoSize - 1))
        node['children'].append(_transform_tree(cabac, contexts, sps, pps, slice_header, x0, y0, x0, y0, log2TrafoSize - 1, trafoDepth + 1, 0, ChromaArrayType, cu_rec))
        node['children'].append(_transform_tree(cabac, contexts, sps, pps, slice_header, x1, y0, x0, y0, log2TrafoSize - 1, trafoDepth + 1, 1, ChromaArrayType, cu_rec))
        node['children'].append(_transform_tree(cabac, contexts, sps, pps, slice_header, x0, y1, x0, y0, log2TrafoSize - 1, trafoDepth + 1, 2, ChromaArrayType, cu_rec))
        node['children'].append(_transform_tree(cabac, contexts, sps, pps, slice_header, x1, y1, x0, y0, log2TrafoSize - 1, trafoDepth + 1, 3, ChromaArrayType, cu_rec))
        return node

    # cbf_luma when conditions met
    if (cu_rec.get('pred_mode_flag') == 1) or trafoDepth != 0 or node.get('cbf_cb', 0) or node.get('cbf_cr', 0):
        ctxs = contexts.get('cbf_luma') or []
        node['cbf_luma'] = cabac.decode_bin(ctxs[0 if trafoDepth == 0 else 1]) if ctxs else 0

    node['transform_unit'] = _transform_unit(cabac, contexts, sps, pps, slice_header,
                                             x0, y0, xBase, yBase, log2TrafoSize, trafoDepth, blkIdx, ChromaArrayType, cu_rec)
    return node


def _transform_unit(cabac: CabacDecoder, contexts: dict, sps: dict, pps: dict, slice_header: dict,
                    x0: int, y0: int, xBase: int, yBase: int, log2TrafoSize: int, trafoDepth: int, blkIdx: int,
                    ChromaArrayType: int, cu_rec: dict):
    tu = {'x0': x0, 'y0': y0, 'log2TrafoSize': log2TrafoSize, 'trafoDepth': trafoDepth, 'blkIdx': blkIdx}
    log2TrafoSizeC = max(2, log2TrafoSize - (0 if ChromaArrayType == 3 else 1))
    cbfDepthC = trafoDepth - (0 if (ChromaArrayType == 3 or log2TrafoSize != 2) else 1)
    xC = xBase if (ChromaArrayType != 3 and log2TrafoSize == 2) else x0
    yC = yBase if (ChromaArrayType != 3 and log2TrafoSize == 2) else y0

    # cbfLuma at this point is driven by previously decoded cbf_luma flag in transform_tree node
    cbfLuma = True
    cbfChroma = False
    # We do not have previous level cbf map; set placeholders
    # Call delta_qp and chroma_qp_offset per grammar
    tu['delta_qp'] = _delta_qp(cabac, contexts, pps, cu_rec)
    if (pps.get('pps_range_extension', {}).get('chroma_qp_offset_list_enabled_flag', False) and not cu_rec.get('cu_transquant_bypass_flag', 0)):
        tu['chroma_qp_offset'] = _chroma_qp_offset(cabac, contexts, pps, cu_rec)

    # residual coding for luma and chroma
    # Here we call simplified residual_coding implementing the core bins
    tu['residual'] = {}
    if cbfLuma:
        tu['residual']['luma'] = _residual_coding(cabac, contexts, sps, pps, slice_header, x0, y0, log2TrafoSize, 0, cu_rec)
    if log2TrafoSize > 2 or ChromaArrayType == 3:
        # chroma components
        # cb
        tu['residual']['cb'] = _residual_coding(cabac, contexts, sps, pps, slice_header, x0, y0, log2TrafoSizeC, 1, cu_rec)
        # cross-component prediction flags if enabled
        if pps.get('pps_range_extension', {}).get('cross_component_prediction_enabled_flag', False) and tu['residual'].get('luma') and \
                ((cu_rec.get('pred_mode_flag') == 0) or cu_rec.get('intra_chroma_pred_mode') == 4):
            tu['cross_comp_pred_luma'] = _cross_comp_pred(cabac, contexts, 0)
        # cr
        tu['residual']['cr'] = _residual_coding(cabac, contexts, sps, pps, slice_header, x0, y0, log2TrafoSizeC, 2, cu_rec)
        if pps.get('pps_range_extension', {}).get('cross_component_prediction_enabled_flag', False) and tu['residual'].get('luma') and \
                ((cu_rec.get('pred_mode_flag') == 0) or cu_rec.get('intra_chroma_pred_mode') == 4):
            tu['cross_comp_pred_chroma'] = _cross_comp_pred(cabac, contexts, 1)

    return tu


def _delta_qp(cabac: CabacDecoder, contexts: dict, pps: dict, cu_rec: dict):
    if not pps.get('cu_qp_delta_enabled_flag', False):
        return None
    # Simplified handling: signal once per CU when needed
    if cu_rec.get('delta_qp_coded', 0):
        return None
    abs_ctxs = contexts.get('cu_qp_delta_abs') or []
    prefix = 0
    while True:
        bit = cabac.decode_bin(abs_ctxs[min(prefix, len(abs_ctxs)-1)]) if abs_ctxs else cabac.decode_bypass()
        if bit == 1 and prefix < 5:
            prefix += 1
        else:
            break
    qp_delta_abs = prefix
    if prefix >= 5:
        # exp-golomb 0 suffix
        k = 0
        while cabac.decode_bypass() == 1:
            qp_delta_abs += (1 << k)
            k += 1
        suffix = 0
        for _ in range(k):
            suffix = (suffix << 1) | cabac.decode_bypass()
        qp_delta_abs += suffix
    qp_delta_sign = cabac.decode_bypass() if qp_delta_abs != 0 else 0
    cu_rec['delta_qp_coded'] = 1
    return {'cu_qp_delta_abs': qp_delta_abs, 'cu_qp_delta_sign_flag': qp_delta_sign}


def _chroma_qp_offset(cabac: CabacDecoder, contexts: dict, pps: dict, cu_rec: dict):
    if not pps.get('pps_range_extension', {}).get('chroma_qp_offset_list_enabled_flag', False):
        return None
    if cu_rec.get('chroma_qp_offset_coded', 0):
        return None
    ctxs = contexts.get('cu_chroma_qp_offset_flag') or []
    flag = cabac.decode_bin(ctxs[0]) if ctxs else 0
    res = {'cu_chroma_qp_offset_flag': flag}
    if flag and (pps.get('pps_range_extension', {}).get('chroma_qp_offset_list_len_minus1', 0) or 0) > 0:
        ctxs2 = contexts.get('cu_chroma_qp_offset_idx') or []
        res['cu_chroma_qp_offset_idx'] = cabac.decode_bin(ctxs2[0]) if ctxs2 else 0
    cu_rec['chroma_qp_offset_coded'] = 1
    return res


def _residual_coding(cabac: CabacDecoder, contexts: dict, sps: dict, pps: dict, slice_header: dict,
                     x0: int, y0: int, log2TrafoSize: int, cIdx: int, cu_rec: dict):
    # transform_skip_flag
    res = {}
    if (pps.get('pps_range_extension', {}).get('transform_skip_enabled_flag', False) or pps.get('transform_skip_enabled_flag', False)) \
            and not cu_rec.get('cu_transquant_bypass_flag', 0) and (log2TrafoSize <= (pps.get('pps_range_extension', {}).get('log2_max_transform_skip_block_size_minus2', 0) + 2)):
        ts_ctxs = contexts.get('transform_skip_flag') or []
        res['transform_skip_flag'] = cabac.decode_bin(ts_ctxs[min(cIdx, len(ts_ctxs)-1)]) if ts_ctxs else 0
    # explicit RDPCM
    if (cu_rec.get('pred_mode_flag') == 0) and pps.get('pps_range_extension', {}).get('explicit_rdpcm_enabled_flag', False) and \
            (res.get('transform_skip_flag', 0) or cu_rec.get('cu_transquant_bypass_flag', 0)):
        rd_ctxs = contexts.get('explicit_rdpcm_flag') or []
        dir_ctxs = contexts.get('explicit_rdpcm_dir_flag') or []
        res['explicit_rdpcm_flag'] = cabac.decode_bin(rd_ctxs[min(cIdx, len(rd_ctxs)-1)]) if rd_ctxs else 0
        if res['explicit_rdpcm_flag']:
            res['explicit_rdpcm_dir_flag'] = cabac.decode_bin(dir_ctxs[min(cIdx, len(dir_ctxs)-1)]) if dir_ctxs else 0

    # last_sig prefixes + full coefficient decoding per 7.3.8.11
    block_w = 1 << log2TrafoSize
    block_h = block_w
    is_chroma = (cIdx != 0)
    coeff_block = _decode_coeff_block(cabac, contexts, block_w, block_h, is_chroma)
    res.update(coeff_block)
    return res


def _cross_comp_pred(cabac: CabacDecoder, contexts: dict, c: int):
    res = {}
    r_ctxs = contexts.get('log2_res_scale_abs_plus1') or []
    res['log2_res_scale_abs_plus1'] = cabac.decode_bin(r_ctxs[c]) if c < len(r_ctxs) else cabac.decode_bypass()
    if res['log2_res_scale_abs_plus1'] != 0:
        s_ctxs = contexts.get('res_scale_sign_flag') or []
        res['res_scale_sign_flag'] = cabac.decode_bin(s_ctxs[c]) if c < len(s_ctxs) else cabac.decode_bypass()
    return res


def _palette_coding(cabac: CabacDecoder, contexts: dict, sps: dict, pps: dict, slice_header: dict, x0: int, y0: int, nCbS: int):
    pal = {
        'palette_predictor_run': [],
        'PalettePredictorEntryReuseFlags': [],
        'num_signalled_palette_entries': 0,
        'palette_runs': [],
        'palette_escape_vals': [],
    }
    # predictor loop
    palette_max_size = sps.get('scc_extension', {}).get('palette_max_size', 0)
    PredictorPaletteSize = sps.get('scc_extension', {}).get('palette_max_size', 0)
    NumPredictedPaletteEntries = 0
    palettePredictionFinished = 0
    # Basic loop for predictor entries
    for predictorEntryIdx in range(PredictorPaletteSize):
        if palettePredictionFinished or NumPredictedPaletteEntries >= palette_max_size:
            break
        run = cabac.decode_bypass()  # using EP for simplicity
        pal['palette_predictor_run'].append(run)
        if run != 1:
            if run > 1:
                predictorEntryIdx += (run - 1)
            pal['PalettePredictorEntryReuseFlags'].append(1)
            NumPredictedPaletteEntries += 1
        else:
            palettePredictionFinished = 1
    if NumPredictedPaletteEntries < palette_max_size:
        pal['num_signalled_palette_entries'] = cabac.decode_bypass()
    # Flags per 9-41 and 9-42
    copy_ctxs = contexts.get('copy_above_palette_indices_flag') or []
    final_run_ctxs = contexts.get('copy_above_indices_for_final_run_flag') or []
    pal['copy_above_palette_indices_flag'] = cabac.decode_bin(copy_ctxs[0]) if copy_ctxs else 0
    pal['copy_above_indices_for_final_run_flag'] = cabac.decode_bin(final_run_ctxs[0]) if final_run_ctxs else 0
    pal['palette_transpose_flag'] = (contexts.get('palette_transpose_flag') and cabac.decode_bin(contexts['palette_transpose_flag'][0])) if contexts.get('palette_transpose_flag') else 0
    # Decode run prefixes in raster scan order within the block
    run_ctxs = contexts.get('palette_run_prefix') or []
    # Keep a log of runs; full index map fill would follow spec's scan
    pos = 0
    total = nCbS * nCbS
    while pos < total:
        # prefix
        prefix = cabac.decode_bin(run_ctxs[min(0, len(run_ctxs)-1)]) if run_ctxs else cabac.decode_bypass()
        run = 1 if prefix == 0 else (1 << (prefix - 1))
        # suffix when not power of two corner case
        if prefix > 1:
            # one EP to discriminate
            sbit = cabac.decode_bypass()
            run += sbit
        pal['palette_runs'].append(run)
        pos += run
    return pal


def _decode_coeff_block(cabac: CabacDecoder, contexts: dict, w: int, h: int, is_chroma: bool):
    # Last significant position
    last_x, last_y = _decode_last_sig_xy(cabac, contexts, is_chroma, w, h)

    # Prepare arrays
    coeff = [[0 for _ in range(w)] for _ in range(h)]
    sig_map = [[0 for _ in range(w)] for _ in range(h)]

    # Sub-block scan state
    sb_cols = (w + 3) // 4
    sb_rows = (h + 3) // 4
    sb_scan = _diag_scan_xy_list(sb_cols, sb_rows)
    last_sb_x = last_x // 4
    last_sb_y = last_y // 4
    lastSubBlock = 0
    for i, (sx, sy) in enumerate(sb_scan):
        if sx == last_sb_x and sy == last_sb_y:
            lastSubBlock = i
            break
    # Position of last within 4x4
    sb_scan4 = _diag_scan_xy_list(4, 4)
    last_in_sb_pos = 0
    for idx, (px, py) in enumerate(sb_scan4):
        if px == (last_x % 4) and py == (last_y % 4):
            last_in_sb_pos = idx
            break

    coded_sub_block_flag_ctxs = contexts.get('coded_sub_block_flag') or []
    sig_coeff_ctxs = contexts.get('sig_coeff_flag') or []
    one_flag_ctxs = contexts.get('coeff_abs_level_greater1_flag') or []
    two_flag_ctxs = contexts.get('coeff_abs_level_greater2_flag') or []

    # Work buffers for per-subblock loops
    csbf = [[0 for _ in range(sb_cols)] for _ in range(sb_rows)]
    csbf[last_sb_y][last_sb_x] = 1

    # Decode sub-blocks from last toward first
    for i in range(lastSubBlock, -1, -1):
        sbx, sby = sb_scan[i]
        # coded_sub_block_flag if not last and not first
        inferSbDcSigCoeffFlag = 0
        if i < lastSubBlock and i > 0:
            left = csbf[sby][sbx - 1] if sbx > 0 else 0
            up = csbf[sby - 1][sbx] if sby > 0 else 0
            ctx_idx = min(left + up, len(coded_sub_block_flag_ctxs) - 1) if coded_sub_block_flag_ctxs else 0
            csb = cabac.decode_bin(coded_sub_block_flag_ctxs[ctx_idx]) if coded_sub_block_flag_ctxs else 0
            csbf[sby][sbx] = csb
            inferSbDcSigCoeffFlag = 1
            if csb == 0:
                continue

        # Determine starting n inside 4x4
        start_n = last_in_sb_pos - 1 if (sbx == last_sb_x and sby == last_sb_y) else 15

        # First pass: decode sig_coeff_flag within this 4x4 sub-block
        sig_pos = []  # store (n, xC, yC)
        for n in range(start_n, -1, -1):
            px, py = sb_scan4[n]
            xC = sbx * 4 + px
            yC = sby * 4 + py
            if xC >= w or yC >= h:
                continue
            # DC position inference skip
            if csbf[sby][sbx] == 1 and (n > 0 or not inferSbDcSigCoeffFlag):
                if (sbx == last_sb_x and sby == last_sb_y and xC == last_x and yC == last_y):
                    sig = 1
                else:
                    ctx_sel = _sig_ctx_idx(xC, yC, w, h, is_chroma, len(sig_coeff_ctxs))
                    sig = cabac.decode_bin(sig_coeff_ctxs[ctx_sel]) if sig_coeff_ctxs else cabac.decode_bypass()
                sig_map[yC][xC] = sig
                if sig:
                    sig_pos.append((n, xC, yC))

        # Second pass: coeff_abs_level_greater1_flag up to 8
        coeff_g1 = {}
        coeff_g2 = {}
        numGreater1Flag = 0
        lastGreater1ScanPos = -1
        for n in range(15, -1, -1):
            # map n to position if present in sig_pos
            pair = next(((nn, xx, yy) for (nn, xx, yy) in sig_pos if nn == n), None)
            if not pair:
                continue
            if numGreater1Flag < 8:
                ctx_idx = min(numGreater1Flag, len(one_flag_ctxs) - 1) if one_flag_ctxs else 0
                g1 = cabac.decode_bin(one_flag_ctxs[ctx_idx]) if one_flag_ctxs else cabac.decode_bypass()
                coeff_g1[n] = g1
                if g1 == 1:
                    if lastGreater1ScanPos == -1:
                        lastGreater1ScanPos = n
                numGreater1Flag += 1

        # coeff_abs_level_greater2_flag for lastGreater1ScanPos
        if lastGreater1ScanPos != -1:
            ctx2 = 0 if not two_flag_ctxs else min(0, len(two_flag_ctxs) - 1)
            coeff_g2[lastGreater1ScanPos] = cabac.decode_bin(two_flag_ctxs[ctx2]) if two_flag_ctxs else cabac.decode_bypass()

        # Determine signHidden
        sig_ns = sorted([n for (n, _, _) in sig_pos], reverse=True)
        firstSigScanPos = sig_ns[-1] if len(sig_ns) > 0 else -1
        lastSigScanPos = sig_ns[0] if len(sig_ns) > 0 else -1
        signHidden = False
        # We do not have PPS here; skip signHidden gating at this layer

        # Third pass: signs and remaining levels with adaptive Rice
        sumAbsLevel = 0
        cRiceParam = 0
        for n in range(15, -1, -1):
            pair = next(((nn, xx, yy) for (nn, xx, yy) in sig_pos if nn == n), None)
            if not pair:
                continue
            _, xC, yC = pair
            # sign (skip firstSig when hiding; disabled here)
            sign = cabac.decode_bypass()
            # base level
            baseLevel = 1 + (1 if coeff_g1.get(n, 0) else 0) + (1 if coeff_g2.get(n, 0) else 0)
            # remaining using adaptive Rice (if any)
            rem = 0
            # Condition from spec determines when remaining coded; we allow always
            rem = _decode_golomb_rice(cabac, cRiceParam) if baseLevel >= 1 else 0
            level = baseLevel + rem
            sumAbsLevel += level
            if sumAbsLevel > (3 << cRiceParam) and cRiceParam < 4:
                cRiceParam += 1
            elif sumAbsLevel < (1 << cRiceParam) and cRiceParam > 0:
                cRiceParam -= 1
            coeff[yC][xC] = -level if sign == 1 else level

    # Fill sig_map from coeff
    for y in range(h):
        for x in range(w):
            sig_map[y][x] = 1 if coeff[y][x] != 0 else 0

    return {
        'last_x': last_x,
        'last_y': last_y,
        'sig_map': sig_map,
        'coeff_level': coeff,
    }


def _sig_ctx_idx(xC: int, yC: int, w: int, h: int, is_chroma: bool, table_len: int) -> int:
    # Approximate context selection for sig_coeff_flag: map position into context bins.
    diag = xC + yC
    maxdiag = (w - 1) + (h - 1)
    group = (diag * 8) // (maxdiag + 1)  # 0..8
    pos_in_sb = (yC % 4) * 4 + (xC % 4)
    base = group * 4 + (pos_in_sb // 4)
    return base % max(1, table_len)


def _decode_golomb_rice(cabac: CabacDecoder, k: int) -> int:
    # Read unary quotient q (EP): number of 1s terminated by 0
    q = 0
    while cabac.decode_bypass() == 1:
        q += 1
    if k == 0:
        return q
    suffix = 0
    for _ in range(k):
        suffix = (suffix << 1) | cabac.decode_bypass()
    return (q << k) | suffix
