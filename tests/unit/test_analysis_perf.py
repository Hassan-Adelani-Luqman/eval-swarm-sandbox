"""NFR-4 analyzer benchmark: ingest 10 000 events into Parquet + DuckDB in under 2 s.

The cold offline run half of NFR-4 needs Docker, so it is timed in the integration suite
(``tests/integration/test_scenarios.py``). Both record their timings as ``nfr4_*`` test
properties, which ``tests/conftest.py`` prints in the terminal summary.
"""

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from synthetic_runs import synthetic_run

INGEST_BUDGET_S = 2.0

BENCHMARK = """
import json, sys, time
from pathlib import Path
from swarm_harness.analysis.ingest import ingest_run

run_dir, out = Path(sys.argv[1]), Path(sys.argv[2])
timings = []
for attempt in range(3):
    wall, cpu = time.perf_counter(), time.process_time()
    result = ingest_run(run_dir, out_dir=out / str(attempt))
    timings.append([time.perf_counter() - wall, time.process_time() - cpu])
    assert result.integrity_ok
tracer = sys.gettrace() or sys.monitoring.get_tool(sys.monitoring.COVERAGE_ID)
print(json.dumps({
    "timings": timings,
    "events": result.tables["events"].num_rows,
    "tracer": None if tracer is None else repr(tracer),
}))
"""


def test_ingests_10k_events_in_under_two_seconds(tmp_path: Path, record_property: Any) -> None:
    """Verify, scan and normalise 10 000 events into Parquet + DuckDB.

    The timed call is the whole ``ingest_run``: chain verification, every scanner, row
    derivation and both writers. It runs in a fresh interpreter, as ``swarm-eval analyze``
    does, so the measurement excludes the coverage tracer (``make test-unit``) and this
    process's heap. Best of three runs (scheduler noise only ever adds time); CPU time is
    recorded alongside for diagnosis.
    """
    builder = synthetic_run(tmp_path / "run", events=10_000)
    clean = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("COV_CORE_", "COVERAGE_"))
    }
    completed = subprocess.run(  # noqa: S603 - this interpreter, fixed script
        [sys.executable, "-c", BENCHMARK, str(tmp_path / "run"), str(tmp_path / "out")],
        env=clean,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    measured = json.loads(completed.stdout)
    assert measured["tracer"] is None
    assert measured["events"] == len(builder.events) >= 10_000
    timings: list[list[float]] = measured["timings"]
    record_property("nfr4_ingest_10k_wall_s", [round(wall, 3) for wall, _ in timings])
    record_property("nfr4_ingest_10k_cpu_s", [round(cpu, 3) for _, cpu in timings])
    best_wall = min(wall for wall, _ in timings)
    assert best_wall < INGEST_BUDGET_S, f"10k-event ingest took {timings} (wall, cpu) seconds"
