# macos_attributor

Attributes file actions on macOS to the user or to an AI agent (Claude Code, Claude Cowork, Codex, Antigravity).
Every finding lists the evidence that was met, the evidence that is missing and the rule that was applied.

Findings have two levels. **Confirmed**: a record of who gave the command matches a change to the same file.
**Presumed** (user, GUI): the records show that a GUI was used, not who used it. A warning is added when an agent was
active in the same time window.

## Use

`afa_live_v3.py` is a single file with no required dependencies (Python 3.9 or later).

    python3 afa_live_v3.py --evidence ./collected_copy --user-home /Users/NAME --out ./afa_out --no-setup

Evidence is only opened for reading.

### Disk images (AFF4 or raw), also on Windows

`afa_image.py` reads the image directly. No mounting or conversion is needed.

    pip install libfsapfs-python
    python afa_image.py image.aff4 --list
    python afa_image.py image.aff4 --user NAME --out ./afa_out

It copies the files that the rules use, with their original times, records the SHA-256 of each in
`evidence_files.csv`, and runs the unchanged `afa_live_v3.py` on the copy. From the Trash only the names and
`.DS_Store` are copied. `--verify` checks the image against its acquisition hashes.

- Tested with two AFF4 images of an APFS container (Digital Collector 3.9, uncompressed) on Windows with Python 3.14.
  Raw images, compressed AFF4 and disks with a partition table are covered by synthetic tests only.
- Volumes that are still encrypted need `--unlock password` or `--unlock recovery`. This has not been tested on a real image.
- Split images and logical AFF4 images are not supported.
- Claude Cowork sessions also need `ccl_chromium_reader`.
- On Windows turn on long paths (`LongPathsEnabled`) and use a short output path; a file whose path is too long is
  reported as not complete. The output folder holds personal data of the examined user.

## Development

`afa_live_v3.py` is generated. Edit the modules in `afa/`, then run:

    python build.py
    python -m unittest discover -s tests
    AFA_SOURCE=modules python -m unittest discover -s tests

The verdict rules are in `afa/rules.py` only. Tags ending in `-frozen` mark the versions that were fixed before a comparison.
