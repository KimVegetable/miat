import json, pickle, math, collections
from typing import List, Set, Dict
from pathlib import Path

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

def extract_box_paths(node, prefix="") -> List[str]:
    paths = []
    if isinstance(node, dict):
        for k, v in node.items():
            if k in SKIP_KEYS: continue
            p = k if prefix=="" else f"{prefix}.{k}"
            paths.append(p)
            if isinstance(v, dict):
                paths.extend(extract_box_paths(v, p))
            elif isinstance(v, list):
                for itm in v:
                    if isinstance(itm, dict):
                        paths.extend(extract_box_paths(itm, p))
    return paths

def load_model(pkl_path: str):
    with open(pkl_path, "rb") as fp:
        return pickle.load(fp)

def score_sequence(file_dict: Dict) -> float:
    current_dir = Path(__file__).resolve().parent
    model_path = current_dir / "box_sequence_model.pkl"
    model = load_model(model_path)
    pmf, mu, sigma = model["pmf"], model["mu"], model["sigma"]

    seq = extract_box_paths(file_dict["container"])

    # NLL 계산
    ll = 0
    for a, b in zip(seq[:-1], seq[1:]):
        ll += math.log(pmf.get((a, b), 1e-12))
        prob = pmf.get((a, b), 1e-12)  # for test
        # print(f"Transition {a} → {b}: prob={prob:.4e}, log={math.log(prob):.2f}")  # for test
    nll = -ll / max(1, len(seq)-1)

    # z-score → 0-1 정규화
    z = max(0, min(1, (nll - mu) / (3 * sigma)))  # 3σ 컷
    return z                # 0(정상) ─ 1(이상)

# 사용 예
# s = score_sequence("new_file_output.json", "model.pkl")
# print("Anomaly score:", s)