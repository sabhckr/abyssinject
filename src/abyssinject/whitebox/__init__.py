"""whitebox_taint_engine: static analysis of imported source code (never executed).

Milestone 3 provides parsing, language adapters, symbol extraction and the
sink/source/sanitizer registries. Milestone 4 adds control-flow graphs, a
language-neutral IR, the call graph and interprocedural taint analysis.
"""

ENGINE_NAME = "whitebox_taint_engine"
ENGINE_VERSION = "0.4.0"
EXTRACTOR_NAME = "abyss-extract-py"
EXTRACTOR_VERSION = "1.1.0"
TAINT_ENGINE_NAME = "abyss-taint"
TAINT_ENGINE_VERSION = "1.0.0"
