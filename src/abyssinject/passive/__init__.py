"""passive_structural_engine: offline analysis of previously captured HTTP traffic.

This package never sends, modifies or replays requests. It reads artifacts that
were imported into the evidence store and analyses them locally.
"""

ENGINE_NAME = "passive_structural_engine"
ENGINE_VERSION = "0.2.0"
NORMALIZER_NAME = "abyss-normalize-py"
NORMALIZER_VERSION = "1.1.0"
