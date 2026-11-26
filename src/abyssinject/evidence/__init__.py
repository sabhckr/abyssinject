"""evidence_integrity_engine: content-addressed storage, manifests, verification, provenance.

Everything here works on the local workspace (database and evidence store). It has no
network client. A hash shows only that bytes are unchanged relative to what was recorded;
it never shows that a capture is truthful, complete or authentic.
"""

ENGINE_NAME = "evidence_integrity_engine"
ENGINE_VERSION = "0.6.0"
