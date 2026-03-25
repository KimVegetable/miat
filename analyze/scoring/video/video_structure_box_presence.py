import pickle, os
from typing import List, Dict, Any, Set
from scipy.stats import entropy
from pathlib import Path
import math

# ──────────────────────────────────────────────────────────
# 사용자 정의: 스킵할 키 집합
SKIP_KEYS: Set[str] = {"subatoms", "data", "payload", "version", "flags", "creation_time", "modification_time", "timescale", "duration", "rate", "volume", "reserved", "matrix",
             "preview_time", "preview_duration", "poster_time", "selection_time", "selection_duration", "current_time",
             "next_track_id", "value", "pre_defined", "handler_type", "reserved", "major_brand", "minor_version", "brands", "type", "name", "keys", "create_time", "modify_time", "track_id", "reserved2", "layer", "width", "height", "alt_group",
             "entries", "entry_count", "reserved3", "time_scale", "language", "quality", "graphics_mode", "opcolor", "sample_size", "sample_count", 
             "offsets", "balance", "descriptions", "grouping", "description_count", "sample_description_index", "default_sample_duration", "default_sample_size", 
             "default_sample_description_index", "default_sample_duration", "default_sample_size", "default_sample_flags", "sequence_number", "default_length", 
             "grouping_type", "description_count", "samples", "data_offset"}   # 필요하면 추가
# ──────────────────────────────────────────────────────────


def _extract(node: Any, prefix="") -> List[str]:
    paths=[]
    if isinstance(node,dict):
        for k,v in node.items():
            if k in SKIP_KEYS: continue
            p = k if not prefix else f"{prefix}.{k}"
            paths.append(p)
            if isinstance(v,dict): paths.extend(_extract(v,p))
            elif isinstance(v,list):
                for it in v:
                    if isinstance(it,dict):
                        paths.extend(_extract(it,p))
    return paths


def load_model(pkl_path: str):
    with open(pkl_path, "rb") as fp:
        return pickle.load(fp)

def score_presence(file_dict: Dict) -> float:
    """
    0(정상) ─ 1(심각 이상)
    · Unknown box 발견시 즉시 1.0
    · 그렇지 않으면 JSD 기반 z-score
    """
    current_dir = Path(__file__).resolve().parent
    model_path = current_dir / "box_presence_model.pkl"
    m = load_model(model_path)
    vocab, p_hist, mu, sigma = m["vocab"], m["p_hist"], m["mu"], m["sigma"]

    seq = _extract(file_dict.get("container", {}))

    # Unknown 박스 체크
    if any(box not in vocab for box in seq):
        return 1.0                  # Fatal anomaly

    # 분포 q 계산
    cnt = {v:0 for v in vocab}
    for b in seq:
        cnt[b]+=1
    total = sum(cnt.values()) or 1
    q = [cnt[v]/total for v in vocab]

    # # for test
    # for i, box in enumerate(vocab):
    #     print(f"{box}: expected={p_hist[i]:.3f}, actual={q[i]:.3f}, diff={q[i]-p_hist[i]:.3f}")

    # JSD
    m_mix = [(pi+qi)/2 for pi, qi in zip(p_hist, q)]
    jsd = 0.5*entropy(p_hist, m_mix, base=2) + \
          0.5*entropy(q, m_mix, base=2)

    # z-score 정규화 (3σ 컷)
    z = (jsd - mu) / (3*sigma) if sigma else 0.0
    return max(0.0, min(1.0, z))