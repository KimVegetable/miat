from typing import Dict, List
from analyze.models import DomainResult

# 도메인별 스코어링 함수
from analyze.scoring.scoring_audio import (
    audio_structure, audio_metadata, audio_compression
)
from analyze.scoring.scoring_image import (
    image_structure, image_metadata, image_compression
)
from analyze.scoring.scoring_video import (
    video_structure, video_metadata, video_compression
)

# 가중치 설정 (필요 시 조정)
BETA = {
    "audio_structure": 1, "audio_metadata": 1, "audio_compression": 1,
    "video_structure": 1, "video_metadata": 1, "video_compression": 1,
    "image_structure": 1, "image_metadata": 1, "image_compression": 1,
}

# ────────────────────────────────────────────────────────────────
def _is_audio(file_dict) -> bool:
    """TODO: 오디오 스트림 존재 여부 판별 로직 구현"""
    return bool(file_dict.get("audio_streams"))

def _is_video(file_dict) -> bool:
    """TODO: 비디오 스트림 존재 여부 판별 로직 구현"""
    return bool(file_dict.get("video_streams"))

def _is_image(file_dict) -> bool:
    """TODO: 이미지 컨테이너 여부 판별 로직 구현
       (ex. 확장자 .jpg, .png 혹은 container.key 에 'IHDR' 등)"""
    path = file_dict.get("file_path", "").lower()
    return path.endswith((".jpg", ".jpeg", ".png", ".tiff", ".heic"))
# ────────────────────────────────────────────────────────────────


def _run_domain_funcs(func_map, file_dict) -> Dict[str, DomainResult]:
    """주어진 func_map 을 돌며 DomainResult 딕셔너리 반환"""
    results = {}
    for name, func in func_map.items():
        results[name] = func(file_dict)          # DomainResult 반환 가정
    return results


def _aggregate_score(domain_results: Dict[str, DomainResult]) -> float:
    """가중 평균으로 0~1 CDAS 산출"""
    w_sum = a_sum = 0.0
    for name, res in domain_results.items():
        beta = BETA.get(name, 1)
        a_sum += res.score * beta
        w_sum += beta
    return a_sum / w_sum if w_sum else 0.0


def compute_cdas(all_parsed_data: List[Dict]) -> List[Dict]:
    """
    각 파일별(report)로
      { file_path, audio, image, video, cdas } 구조의 리스트 반환
    """
    reports = []

    for file_dict in all_parsed_data:
        path = file_dict.get("file_path", "unknown")
        report = {"file_path": path}

        # ── 오디오 도메인 ─────────────────
        if _is_audio(file_dict):
            audio_funcs = {
                "audio_structure": audio_structure,
                "audio_metadata":  audio_metadata,
                "audio_compression": audio_compression,
            }
            audio_res = _run_domain_funcs(audio_funcs, file_dict)
            report["audio_domains"] = audio_res
            report["audio_cdas"]    = _aggregate_score(audio_res)

        # ── 비디오 도메인 ─────────────────
        if _is_video(file_dict):
            video_funcs = {
                "video_structure": video_structure,
                "video_metadata":  video_metadata,
                "video_compression": video_compression,
            }
            video_res = _run_domain_funcs(video_funcs, file_dict)
            score = video_res['video_structure'].score*0.8 + video_res['video_metadata'].score*0.2
            risk_tier = None
            if score < 0.25:
                risk_tier = 'Low'
            elif score >= 0.25 and score < 0.6:
                risk_tier = 'Review'
            else:
                risk_tier = 'Critical'

            def print_status(status):
                RESET = "\033[0m"
                COLORS = {
                    "Low": "\033[0m",            # 기본색
                    "Review": "\033[93m",        # 밝은 노란색
                    "Critical": "\033[91m"       # 빨간색
                }

                color = COLORS.get(status, "\033[0m")
                print(f"{color}{status}{RESET}")

            print(f'[이상도 평가] 점수: {score}, 위험도: ', end="")
            print_status(risk_tier)

            report["video_domains"] = video_res
            report["video_cdas"]    = _aggregate_score(video_res)

        # ── 이미지 도메인 ─────────────────
        if _is_image(file_dict):
            image_funcs = {
                "image_structure": image_structure,
                "image_metadata":  image_metadata,
                "image_compression": image_compression,
            }
            image_res = _run_domain_funcs(image_funcs, file_dict)
            report["image_domains"] = image_res
            report["image_cdas"]    = _aggregate_score(image_res)

        # 파일에 아무 도메인도 매칭되지 않을 경우 예외 처리
        if (
            "audio_cdas" not in report
            and "video_cdas" not in report
            and "image_cdas" not in report
        ):
            # TODO: 필요 시 로깅 또는 디폴트 처리
            pass

        reports.append(report)

    return reports