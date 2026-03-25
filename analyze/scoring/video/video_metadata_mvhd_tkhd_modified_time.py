
from typing import Dict

def score_mvhd_tkhd_modified_time(file_dict: Dict) -> float:
    moov = file_dict.get("container", None).get("moov", None)
    
    try:
        if moov is not None:
            mvhd_modification_time = moov.get("mvhd", {}).get("modification_time")
            traks = moov.get("trak", [])
            
            if not isinstance(traks, list):
                traks = [traks]  # trak이 하나일 때도 리스트로 처리

            for trak in traks:
                mdia = trak.get("mdia", {})
                hdlr = mdia.get("hdlr", {})
                if hdlr.get("handler_type") == "vide":
                    tkhd = trak.get("tkhd", {})
                    tkhd_modification_time = tkhd.get("modification_time")
                    
                    if tkhd_modification_time is not None and mvhd_modification_time is not None:
                        if tkhd_modification_time > mvhd_modification_time:
                            return 1
                        else:
                            return 0
    except Exception:
        return 0


    return 0