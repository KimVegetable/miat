"""
HEVC CABAC tables and context initialization values.

This module contains the following tables extracted from ITU-T H.265 (2024-07):

- Table 9-52: rangeTabLps depending on pStateIdx and qRangeIdx
- Table 9-53: State transition table (transIdxLps, transIdxMps)

And the following context model initialization value tables used to initialize
context models for various syntax elements (Tables 9-5 through 9-42).

All values are provided as plain Python lists for straightforward access.
"""

# Table 9-52 – Specification of rangeTabLps depending on the values of pStateIdx and qRangeIdx
# range_tab_lps[pStateIdx][qRangeIdx]
range_tab_lps = [
    [128, 176, 208, 240],  # 0
    [128, 167, 197, 227],  # 1
    [128, 158, 187, 216],  # 2
    [123, 150, 178, 205],  # 3
    [116, 142, 169, 195],  # 4
    [111, 135, 160, 185],  # 5
    [105, 128, 152, 175],  # 6
    [100, 122, 144, 166],  # 7
    [ 95, 116, 137, 158],  # 8
    [ 90, 110, 130, 150],  # 9
    [ 85, 104, 123, 142],  # 10
    [ 81,  99, 117, 135],  # 11
    [ 77,  94, 111, 128],  # 12
    [ 73,  89, 105, 122],  # 13
    [ 69,  85, 100, 116],  # 14
    [ 66,  80,  95, 110],  # 15
    [ 62,  76,  90, 104],  # 16
    [ 59,  72,  86,  99],  # 17
    [ 56,  69,  81,  94],  # 18
    [ 53,  65,  77,  89],  # 19
    [ 51,  62,  73,  85],  # 20
    [ 48,  59,  69,  80],  # 21
    [ 46,  56,  66,  76],  # 22
    [ 43,  53,  63,  72],  # 23
    [ 41,  50,  59,  69],  # 24
    [ 39,  48,  56,  65],  # 25
    [ 37,  45,  54,  62],  # 26
    [ 35,  43,  51,  59],  # 27
    [ 33,  41,  48,  56],  # 28
    [ 32,  39,  46,  53],  # 29
    [ 30,  37,  43,  50],  # 30
    [ 29,  35,  41,  48],  # 31
    [ 27,  33,  39,  45],  # 32
    [ 26,  31,  37,  43],  # 33
    [ 24,  30,  35,  41],  # 34
    [ 23,  28,  33,  39],  # 35
    [ 22,  27,  32,  37],  # 36
    [ 21,  26,  30,  35],  # 37
    [ 20,  24,  29,  33],  # 38
    [ 19,  23,  27,  31],  # 39
    [ 18,  22,  26,  30],  # 40
    [ 17,  21,  25,  28],  # 41
    [ 16,  20,  23,  27],  # 42
    [ 15,  19,  22,  25],  # 43
    [ 14,  18,  21,  24],  # 44
    [ 14,  17,  20,  23],  # 45
    [ 13,  16,  19,  22],  # 46
    [ 12,  15,  18,  21],  # 47
    [ 12,  14,  17,  20],  # 48
    [ 11,  14,  16,  19],  # 49
    [ 11,  13,  15,  18],  # 50
    [ 10,  12,  15,  17],  # 51
    [ 10,  12,  14,  16],  # 52
    [  9,  11,  13,  15],  # 53
    [  9,  11,  12,  14],  # 54
    [  8,  10,  12,  14],  # 55
    [  8,   9,  11,  13],  # 56
    [  7,   9,  11,  12],  # 57
    [  7,   9,  10,  12],  # 58
    [  7,   8,  10,  11],  # 59
    [  6,   8,   9,  11],  # 60
    [  6,   7,   9,  10],  # 61
    [  6,   7,   8,   9],  # 62
    [  2,   2,   2,   2],  # 63
]


# Table 9-53 – State transition table
# trans_idx_lps[pStateIdx] and trans_idx_mps[pStateIdx]
trans_idx_lps = [
     0,  0,  1,  2,  2,  4,  4,  5,  6,  7,  8,  9,  9, 11, 11, 12,
    13, 13, 15, 15, 16, 16, 18, 18, 19, 19, 21, 21, 22, 22, 23, 24,
    24, 25, 26, 26, 27, 27, 28, 29, 29, 30, 30, 30, 31, 32, 32, 33,
    33, 33, 34, 34, 35, 35, 35, 36, 36, 36, 37, 37, 37, 38, 38, 63,
]

trans_idx_mps = [
     1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15, 16,
    17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
    33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48,
    49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 62, 63,
]


# Context initialization values (Tables 9-5 through 9-42)
# Each entry is a list of initValue per ctxIdx in scanning order specified by the spec.
init_values = {
    # Table 9-5 – sao_merge_left_flag and sao_merge_up_flag
    'sao_merge_flag': [153, 153, 153],

    # Table 9-6 – sao_type_idx_luma and sao_type_idx_chroma
    'sao_type_idx_luma':  [200, 185, 160],
    'sao_type_idx_chroma':[200, 185, 160],

    # Table 9-7 – split_cu_flag
    'split_cu_flag': [139, 141, 157, 107, 139, 126, 107, 139, 126],

    # Table 9-8 – cu_transquant_bypass_flag
    'cu_transquant_bypass_flag': [154, 154, 154],

    # Table 9-9 – cu_skip_flag
    'cu_skip_flag': [197, 185, 201, 197, 185, 201],

    # Table 9-10 – pred_mode_flag
    'pred_mode_flag': [149, 134],

    # Table 9-11 – part_mode
    'part_mode': [184, 154, 139, 154, 154, 154, 139, 154, 154],

    # Table 9-12 – prev_intra_luma_pred_flag
    'prev_intra_luma_pred_flag': [184, 154, 183],

    # Table 9-13 – intra_chroma_pred_mode
    'intra_chroma_pred_mode': [63, 152, 152],

    # Table 9-14 – rqt_root_cbf
    'rqt_root_cbf': [79, 79],

    # Table 9-15 – merge_flag
    'merge_flag': [110, 154],

    # Table 9-16 – merge_idx
    'merge_idx': [122, 137],

    # Table 9-17 – inter_pred_idc
    'inter_pred_idc': [95, 79, 63, 31, 31, 95, 79, 63, 31, 31],

    # Table 9-18 – ref_idx_l0 and ref_idx_l1
    'ref_idx_l0': [153, 153, 153, 153],
    'ref_idx_l1': [153, 153, 153, 153],

    # Table 9-19 – mvp_l0_flag and mvp_l1_flag
    'mvp_l0_flag': [168, 168],
    'mvp_l1_flag': [168, 168],

    # Table 9-20 – split_transform_flag
    'split_transform_flag': [153, 138, 138, 124, 138, 94, 224, 167, 122],

    # Table 9-21 – cbf_luma
    'cbf_luma': [111, 141, 153, 111, 153, 111],

    # Table 9-22 – cbf_cb and cbf_cr
    'cbf_cb': [94, 138, 182, 154, 149, 107, 167, 154, 149, 92, 167, 154, 154, 154, 154],
    'cbf_cr': [94, 138, 182, 154, 149, 107, 167, 154, 149, 92, 167, 154, 154, 154, 154],

    # Table 9-23 – abs_mvd_greater0_flag and abs_mvd_greater1_flag
    'abs_mvd_greater0_flag': [140, 198, 169, 198],
    'abs_mvd_greater1_flag': [140, 198, 169, 198],

    # Table 9-24 – cu_qp_delta_abs
    'cu_qp_delta_abs': [154, 154, 154, 154, 154, 154],

    # Table 9-25 – transform_skip_flag
    'transform_skip_flag': [139, 139, 139, 139, 139, 139],

    # Table 9-26 – last_sig_coeff_x_prefix
    'last_sig_coeff_x_prefix': [
        110, 110, 124, 125, 140, 153, 125, 127, 140, 109, 111, 143, 127, 111, 79, 108, 123, 63,
        125, 110,  94, 110,  95,  79, 125, 111, 110,  78, 110, 111, 111,  95, 94, 108, 123, 108,
        125, 110, 124, 110,  95,  94, 125, 111, 111,  79, 125, 126, 111, 111, 79, 108, 123,  93,
    ],

    # Table 9-27 – last_sig_coeff_y_prefix
    'last_sig_coeff_y_prefix': [
        110, 110, 124, 125, 140, 153, 125, 127, 140, 109, 111, 143, 127, 111, 79, 108, 123, 63,
        125, 110,  94, 110,  95,  79, 125, 111, 110,  78, 110, 111, 111,  95, 94, 108, 123, 108,
        125, 110, 124, 110,  95,  94, 125, 111, 111,  79, 125, 126, 111, 111, 79, 108, 123,  93,
    ],

    # Table 9-28 – coded_sub_block_flag
    'coded_sub_block_flag': [91, 171, 134, 141, 121, 140, 61, 154, 121, 140, 61, 154],

    # Table 9-29 – sig_coeff_flag (131 entries)
    'sig_coeff_flag': [
        111, 111, 125, 110, 110,  94, 124, 108, 124, 107, 125, 141, 179, 153, 125, 107,
        125, 141, 179, 153, 125, 107, 125, 141, 179, 153, 125, 140, 139, 182, 182, 152,
        136, 153, 154, 166, 183, 140, 136, 153, 154, 166, 183, 140, 136, 153, 154, 170,
        153, 138, 138, 122, 121, 122, 121, 167, 151, 183, 140, 151, 183, 140, 141, 111,
        140, 140, 140, 140,
    ],

    # Table 9-30 – coeff_abs_level_greater1_flag
    'coeff_abs_level_greater1_flag': [
        140,  92, 137, 138, 140, 152, 138, 139, 153,  74, 149,  92, 139, 107, 122, 152,
        140, 179, 166, 182, 140, 227, 122, 197, 154, 196, 196, 167, 154, 152, 167, 182,
        182, 134, 149, 136, 153, 121, 136, 137, 169, 194, 166, 167, 154, 167, 137, 182,
        154, 196, 167, 167, 154, 152, 167, 182, 182, 134, 149, 136, 153, 121, 136, 122,
        169, 208, 166, 167, 154, 152, 167, 182,
    ],

    # Table 9-31 – coeff_abs_level_greater2_flag
    'coeff_abs_level_greater2_flag': [
        138, 153, 136, 167, 152, 152, 107, 167,  91,
        122, 107, 167, 107, 167,  91, 107, 107, 167,
    ],

    # Table 9-32 – explicit_rdpcm_flag
    'explicit_rdpcm_flag': [139, 139, 139, 139],

    # Table 9-33 – explicit_rdpcm_dir_flag
    'explicit_rdpcm_dir_flag': [139, 139, 139, 139],

    # Table 9-34 – cu_chroma_qp_offset_flag
    'cu_chroma_qp_offset_flag': [154, 154, 154],

    # Table 9-35 – cu_chroma_qp_offset_idx
    'cu_chroma_qp_offset_idx': [154, 154, 154],

    # Table 9-36 – log2_res_scale_abs_plus1
    'log2_res_scale_abs_plus1': [
        154, 154, 154, 154, 154, 154, 154, 154, 154,
        154, 154, 154, 154, 154, 154, 154, 154, 154,
        154, 154, 154, 154, 154, 154,
    ],

    # Table 9-37 – res_scale_sign_flag
    'res_scale_sign_flag': [154, 154, 154, 154, 154, 154],

    # Table 9-38 – palette_mode_flag
    'palette_mode_flag': [154, 154, 154],

    # Table 9-39 – tu_residual_act_flag
    'tu_residual_act_flag': [154, 154, 154],

    # Table 9-40 – palette_run_prefix
    'palette_run_prefix': [
        154, 154, 154, 154, 154, 154, 154, 154, 154, 154, 154, 154,
        154, 154, 154, 154, 154, 154, 154, 154, 154, 154, 154, 154,
    ],

    # Table 9-41 – copy_above_palette_indices_flag and copy_above_indices_for_final_run_flag
    'copy_above_palette_indices_flag': [154, 154, 154],
    'copy_above_indices_for_final_run_flag': [154, 154, 154],

    # Table 9-42 – palette_transpose_flag
    'palette_transpose_flag': [154, 154, 154],
}


__all__ = [
    'range_tab_lps',
    'trans_idx_lps',
    'trans_idx_mps',
    'init_values',
]

