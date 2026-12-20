"""Recompute every seed mean and overall mean from recorded integer nanoseconds."""
import csv
import json
import math
import sys
from pathlib import Path

PHASES = (
    "setup", "user_keygen_principal", "user_keygen_agent", "user_sign",
    "user_verify", "authorize", "credential_verify", "agent_sign", "agent_verify",
)
SAMPLING = ("user_sign", "authorize", "agent_sign")


def check_level(directory, level, seeds, repetitions):
    time_fields = ("total", *PHASES)
    sums = [{field: 0 for field in time_fields} for _ in seeds]
    iteration_sums = [{field: 0 for field in SAMPLING} for _ in seeds]
    maxima = [{field: 0 for field in SAMPLING} for _ in seeds]
    counts = [0] * len(seeds)
    failures = [0] * len(seeds)
    exceeded = [0] * len(seeds)
    with (directory / f"m{level}-runs.csv").open(newline="") as fp:
        for row in csv.DictReader(fp):
            assert int(row["level"]) == level
            seed = int(row["seed_number"]) - 1
            assert 0 <= seed < len(seeds)
            assert int(row["repetition"]) == counts[seed] + 1
            counts[seed] += 1
            for field in time_fields:
                value = int(row[f"{field}_ns"])
                assert value > 0
                sums[seed][field] += value
            assert sum(int(row[f"{field}_ns"]) for field in PHASES) <= int(row["total_ns"])
            for field in SAMPLING:
                value = int(row[f"iterations_{field}"])
                assert value >= 1
                iteration_sums[seed][field] += value
                maxima[seed][field] = max(maxima[seed][field], value)
            failures[seed] += int(row["failmask"]) != 0
            exceeded[seed] += any(int(row[f"iterations_{field}"]) > 3 for field in SAMPLING)
    assert counts == [repetitions] * len(seeds)

    def close(a, b):
        assert math.isclose(float(a), b, rel_tol=0, abs_tol=0.00000051), (a, b)

    with (directory / f"m{level}-per-seed.csv").open(newline="") as fp:
        per_seed = list(csv.DictReader(fp))
    assert len(per_seed) == len(seeds)
    for i, row in enumerate(per_seed):
        assert int(row["seed_number"]) == i + 1
        assert row["seed_hex"] == seeds[i]
        assert int(row["level"]) == level
        assert int(row["runs"]) == repetitions
        assert int(row["repetitions_per_seed"]) == repetitions
        assert int(row["failed_runs"]) == failures[i]
        assert int(row["runs_over_iteration_threshold"]) == exceeded[i]
        for field in time_fields:
            close(row[f"{field}_us"], sums[i][field] / repetitions / 1000)
        for field in SAMPLING:
            close(row[f"avg_iterations_{field}"], iteration_sums[i][field] / repetitions)
            assert int(row[f"max_iterations_{field}"]) == maxima[i][field]

    with (directory / f"m{level}-summary.csv").open(newline="") as fp:
        summaries = list(csv.DictReader(fp))
    assert len(summaries) == 1
    summary = summaries[0]
    runs = len(seeds) * repetitions
    assert int(summary["runs"]) == runs
    assert int(summary["seed_count"]) == len(seeds)
    assert int(summary["repetitions_per_seed"]) == repetitions
    assert int(summary["level"]) == level
    for field in time_fields:
        value = sum(s[field] for s in sums) / runs / 1000
        close(summary[f"{field}_us"], value)
        close(value, sum(float(s[f"{field}_us"]) for s in per_seed) / len(seeds))
    for field in SAMPLING:
        close(summary[f"avg_iterations_{field}"], sum(s[field] for s in iteration_sums) / runs)
        assert int(summary[f"max_iterations_{field}"]) == max(s[field] for s in maxima)
    assert int(summary["failed_runs"]) == sum(failures)
    assert int(summary["runs_over_iteration_threshold"]) == sum(exceeded)
    return {
        "level": level, "seeds": len(seeds), "repetitions_per_seed": repetitions,
        "verified_runs": runs, "failed_runs": sum(failures),
        "seeds_over_iteration_threshold": [i + 1 for i, n in enumerate(exceeded) if n],
        "runs_over_iteration_threshold": sum(exceeded),
        "raw_and_per_seed_and_overall_means_match": True,
    }


if __name__ == "__main__":
    directory = Path(sys.argv[1])
    seed_file = Path(sys.argv[2])
    repetitions = int(sys.argv[3])
    seeds = seed_file.read_text(encoding="utf-8-sig").splitlines()
    seeds = [seed.strip().upper() for seed in seeds]
    assert len(seeds) == len(set(seeds)) == 100
    assert all(len(bytes.fromhex(seed)) == 32 for seed in seeds)
    result = [check_level(directory, level, seeds, repetitions) for level in (2, 3, 5)]
    with (directory / "summary.csv").open(newline="") as fp:
        merged = list(csv.DictReader(fp))
    assert [int(row["level"]) for row in merged] == [2, 3, 5]
    for row in merged:
        with (directory / f"m{row['level']}-summary.csv").open(newline="") as fp:
            assert row == next(csv.DictReader(fp))
    print(json.dumps(result, ensure_ascii=False, indent=2))
