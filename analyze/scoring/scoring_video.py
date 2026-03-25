from analyze.models import DomainResult, Finding
from analyze.scoring.video.video_structure_box_sequence import score_sequence
from analyze.scoring.video.video_structure_box_presence import score_presence
from analyze.scoring.video.video_metadata_sei_decoding_info import score_sei_decoding_info
from analyze.scoring.video.video_metadata_mvhd_tkhd_modified_time import score_mvhd_tkhd_modified_time

def video_structure(video_dict):
    findings = []

    # 순서 기반 점수
    seq_score = score_sequence(video_dict)
    findings.append(Finding( item="Box sequence", value=seq_score,
                             severity="Critical" if seq_score>0.7 else "Low",
                             comment="Anomaly score based on box order."))
    
    # 종류 기반 점수
    pres_score = score_presence(video_dict)
    findings.append(Finding( item="Box presence", value=pres_score,
                             severity="Critical" if pres_score>0.7 else "Low",
                             comment="Anomaly score based on missing/unknown boxes."))
    
    score = _normalize(seq_score*0.5 + pres_score*0.5)   # normalize from 0 to 1

    # for printing
    print(f'\n[Video structure] {video_dict['file_path']}\nTotal: {score}, Score of box sequnece: {seq_score}, Score of box presence: {pres_score}')

    return DomainResult(domain="video_structure", score=score, findings=findings)

def video_metadata(video_dict):
    findings = []
 
    # SEI decoding information
    sei_decoding_info_score = score_sei_decoding_info(video_dict)
    findings.append(
        Finding(
            item="SEI decoding information",
            value=sei_decoding_info_score,
            severity="Critical" if sei_decoding_info_score == 1 else "Low",
            comment="Anomaly score based on SEI decoding messages."
        )
    )

    # mvhd modified <-> tkhd modified 비교
    mvhd_tkhd_modified_time_score = score_mvhd_tkhd_modified_time(video_dict)
    findings.append(
        Finding(
            item="The comparison between the modified times of mvhd and tkhd",
            value=mvhd_tkhd_modified_time_score,
            severity="Critical" if mvhd_tkhd_modified_time_score == 1 else "Low",
            comment="Anomaly score based on the comparison between the modified times of mvhd and tkhd."
        )
    )

    score = _normalize(sei_decoding_info_score*0.9 + mvhd_tkhd_modified_time_score*0.1)   # normalize from 0 to 1

    # for printing
    print(f'[Video metadata] {video_dict['file_path']}\nTotal: {score}, Score of SEI decoidng information: {sei_decoding_info_score}, Score of The comparison between the modified times of mvhd and tkhd: {mvhd_tkhd_modified_time_score}')

    return DomainResult(domain="video_metadata", score=score, findings=findings)

def video_compression(all_parsed_data):
    findings = []

    jitter = 0

    findings.append(
        Finding(
            item="frame_rate_jitter",
            value=jitter,
            severity="Critical" if jitter > 0.8 else "Low",
            comment="Test message."
        )
    )
    score = _normalize(jitter)   # normalize from 0 to 1
    return DomainResult(domain="video_compression", score=score, findings=findings)

def _normalize(value: float,
               lower: float = 0.0,
               upper: float = 1.0) -> float:
    
    if upper <= lower:
        raise ValueError("upper must be larger than lower")
    
    norm = (value - lower) / (upper - lower)
    return max(0.0, min(1.0, norm))