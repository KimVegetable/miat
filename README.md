# Multimedia Integrated Analysis Tool (MIAT)

MIAT is a research-driven toolkit for examining multimedia evidence. It combines container-level and codec-level parsers with forensics heuristics so investigators can trace editing activity, recover residual data, and export results in a structured format. The project originated from multimedia tampering studies and continues to evolve alongside new publications.

---

## Highlights
- Parses ISOBMFF/MP4 structures and surfaces low-level metadata.
- Extracts technical details from H.264/H.265 streams, including residual frame data.
- Detects editing traces from Apple Photos and similar non-reencoding workflows.
- Exports exhaustive JSON reports; for large files we recommend [HugeJsonViewer](https://github.com/WelliSolutions/HugeJsonViewer) or script-based review.

---

## Getting Started
- Download `ffmpeg.exe` and place it under `utils/ffmpeg/ffmpeg.exe` when running from source.
- Pre-built binaries are available in the repository releases.

---

## CLI Options

| Option       | Short             | Description                                       |
|--------------|-------------------|---------------------------------------------------|
| `--parse`    | `-p`              | Enable parse mode                                 |
| `--input`    | `-i` `<path>`     | Directory containing video files                  |
| `--output`   | `-o` `<path>`     | Output directory for reports                      |
| `--export`   | `-e` `json`       | Export parsed data to JSON                        |
| `--apple`    | `-a`              | Detect edited videos produced with Apple Photos   |

---

## Example Commands
- `miat.exe -p -a --input "{absolute_path}" --output "{absolute_path}" --export json`
- `cli/main.py -p -a --input "{absolute_path}" --output "{absolute_path}" --export json`

---

## Demo & Dataset
- [Demo Video](https://youtu.be/I4iX5NW-a2E)
- [Dataset](https://drive.google.com/drive/folders/1CrAOWKht3vmBBK3EgVnfm6_sYQxPvueg?usp=sharing)

---

## Research Publications

### Current Publications
- **2025 · An in-depth forensic examination of edited videos in Apple Photos**  
  Explores non-reencoding edits on Apple platforms, highlights metadata mutations, and demonstrates MIAT workflows for recovering 1–247 unreferenced frames across devices and OS versions.