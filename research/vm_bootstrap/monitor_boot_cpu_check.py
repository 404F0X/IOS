"""Check only the new saved current-record/slot/DT association."""
from importlib import metadata
import json

from monitor_boot_cpu import load_boot_cpu, source


def main():
    phases = {}
    for phase in ("constructor", "exit"):
        actors = {actor: load_boot_cpu(phase, actor) for actor in ("target", "C")}
        comparable = lambda row: {key: value for key, value in row.items()
                                  if key not in ("source_snapshot", "registration_snapshot")}
        assert comparable(actors["target"]) == comparable(actors["C"]), phase
        phases[phase] = actors
    linked = all(row["status"] == "ASSOCIATED" for actors in phases.values() for row in actors.values())
    result = dict(status="PASS_MONITOR_BOOT_CPU_ASSOCIATION" if linked else "MONITOR_BOOT_CPU_UNKNOWN",
                  phases=phases, historical_checks_executed=0, original_instructions_executed=0,
                  bytes_added=0,
                  relation="Saved current CPU record reads match one actually published slot; its physically retained CPU registration tag matches one saved /cpus reg node, whose cpu-id is reported separately.",
                  state_interpretation="The ADT state is a declaration. Current-record observations establish the selected saved boot context; the ten preallocated records do not count running CPUs.",
                  scope="Ordinary CPU identity stores and ADT name/reg/cpu-id/state only; source component ABI remains independent of a full main call chain.",
                  dependencies={name: metadata.version(name) for name in ("construct", "unicorn", "capstone")})
    out = source.handoff.LIVE / "monitor-boot-cpu"
    out.mkdir(parents=True, exist_ok=True)
    (out / "checks.json").write_text(json.dumps(result, indent=2) + "\n")
    print(result["status"], {phase: {key: actors["target"].get(key) for key in
          ("status", "slot", "cpu_id", "registered_affinity", "declared_state", "missing")}
          for phase, actors in phases.items()})


if __name__ == "__main__":
    main()
