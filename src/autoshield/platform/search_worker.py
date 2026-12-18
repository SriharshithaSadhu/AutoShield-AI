"""Private child-process entrypoint; no HTTP interface or operator credentials."""

import os, sys
from pathlib import Path
from .store import connect, SearchJob


def main():
    jid = sys.argv[1]
    engine, S = connect(os.environ["AUTOSHIELD_WORKER_DATABASE"])
    try:
        with S() as s:
            job = s.get(SearchJob, jid)
            if job is None or job.state != "queued":
                return
            algorithm = job.request.get("algorithm", "fixed_reference_bank")
            if job.request.get("telemetry_profile") == "autoshield_native16_v1":
                from .native_search import run_native_search
                run_native_search(jid, S, None, Path(os.environ["AUTOSHIELD_WORKER_ARTIFACTS"]))
                return
            if job.request.get("telemetry_profile", "nf_physical14") != "nf_physical14":
                raise ValueError(
                    "No native dataset adapter verified; historical NF worker cannot execute this profile"
                )
        if algorithm == "fixed_reference_bank":
            from .search import run_search as run
        else:
            from .moo_search import run_moo_search as run
        run(
            jid,
            S,
            Path(os.environ["AUTOSHIELD_WORKER_DATA"]),
            Path(os.environ["AUTOSHIELD_WORKER_ARTIFACTS"]),
        )
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
