"""temporal_forensics_engine: statistics over the timing of previously captured traffic.

The engine reads passive observations that are already in the workspace and
looks for unusual timing and for associations between timing and naturally
occurring request structure. It has no network client and never generates,
sends, modifies, replays or schedules requests, timing probes or payloads.

A timing association is not proof of SQL execution or blind SQL injection.
"""

ENGINE_NAME = "temporal_forensics_engine"
ENGINE_VERSION = "0.5.0"
