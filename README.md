# macos_attributor

Attributes file actions on macOS to the user or to an AI agent (Claude Code, Claude Cowork, Codex, Antigravity).
Every finding lists the evidence that was met, the evidence that is missing and the rule that was applied.

## Use

`afa_live_v3.py` is a single file with no required dependencies (Python 3.9 or later).

    python3 afa_live_v3.py --evidence ./collected_copy --user-home /Users/NAME --out ./afa_out --no-setup

Evidence is only opened for reading.

## Development

`afa_live_v3.py` is generated. Edit the modules in `afa/`, then run:

    python build.py
    python -m unittest discover -s tests
    AFA_SOURCE=modules python -m unittest discover -s tests

The verdict rules are in `afa/rules.py` only. Tags ending in `-frozen` mark the versions that were fixed before a comparison.
