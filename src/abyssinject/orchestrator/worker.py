"""Background runner for ``abyss analysis run --detach``.

``python -m abyssinject.orchestrator.worker <workspace> <job_id> [--resume]``

Runs one job with the actor recorded on the job. SIGTERM and SIGINT stop the job
as *interrupted* (it can be resumed). Output goes to ``<workspace>/jobs/<job>.log``.
"""

from __future__ import annotations

import json
import signal
import sys
from pathlib import Path
from types import FrameType

from abyssinject.core.config import Workspace
from abyssinject.core.errors import AbyssError
from abyssinject.core.policy import KillSwitch
from abyssinject.db.session import make_engine, make_session_factory
from abyssinject.evidence.store import EvidenceStore
from abyssinject.orchestrator.jobs import Runtime, execute_job


def _interrupt(_signum: int, _frame: FrameType | None) -> None:
    raise KeyboardInterrupt


def build_runtime(root: Path) -> Runtime:
    workspace = Workspace.resolve(root)
    settings = workspace.load_settings()
    return Runtime(
        factory=make_session_factory(make_engine(settings.effective_database_url)),
        store=EvidenceStore(workspace.evidence_dir),
        settings=settings,
        kill_switch=KillSwitch(workspace.kill_switch_path),
        redaction_key=workspace.redaction_key(),
        workspace_root=workspace.root,
    )


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    resume = "--resume" in args
    args = [a for a in args if a != "--resume"]
    if len(args) != 2:
        print("usage: python -m abyssinject.orchestrator.worker WORKSPACE JOB_ID [--resume]")
        return 2
    signal.signal(signal.SIGTERM, _interrupt)
    signal.signal(signal.SIGINT, _interrupt)
    try:
        rt = build_runtime(Path(args[0]))
        job = execute_job(rt, args[1], resume=resume, detached=True)
    except KeyboardInterrupt:
        print(json.dumps({"job": args[1], "status": "interrupted"}))
        return 130
    except AbyssError as error:
        print(json.dumps(error.to_dict()))
        return error.exit_code
    print(json.dumps({"job": job.job_id, "status": job.status.value}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
