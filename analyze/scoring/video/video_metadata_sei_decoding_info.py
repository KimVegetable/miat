
from typing import Dict

def score_sei_decoding_info(file_dict: Dict) -> float:
    stream = file_dict.get("video_streams", None)[0]

    try:
        if stream is not None:
            nal_unit = stream.get("nal_units", {}).get("nal_units", {})[0]
            payload = nal_unit.get("parsed_data")[0].get("payload_data")
        
            if payload[16:].startswith(b'x264'):
                return 1
            
    except Exception as e:
        # print(str(e))
        return 0

    return 0