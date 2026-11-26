"""analysis_orchestrator: analysis jobs, cross-module correlation and human review.

The orchestrator only calls the local engines on data already in the workspace. It
has no network client, never generates or replays requests, and never upgrades a
finding's classification: correlation raises investigative priority, and only a
human reviewer can confirm a finding.
"""

ENGINE_NAME = "analysis_orchestrator"
ENGINE_VERSION = "0.7.0"
