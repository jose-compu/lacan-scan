#!/usr/bin/env python3
"""Scanner benchmark: baseline vs candidate lacan binary on one corpus.

Usage:
  bench_daily.py run --old BIN --new BIN --corpus DIR --name NAME [--runs 5] --out FILE.json
  bench_daily.py report RESULT.json... [--threshold 10] [--summary FILE.md]

`run` does one untimed sanity scan per binary, then RUNS alternating timed
scans (old, new, old, new, ...). Each scan's wall time and peak RSS come from
os.wait4 on that child alone. `report` prints a markdown table (median wall
time, median of per-run peak RSS) and exits 1 when any metric regresses by more than the threshold.
"""
import argparse, json, os, statistics, subprocess, sys, tempfile, time


def scan(binary, corpus, sarif):
    cmd = [binary, "scan", corpus, "--fail-on", "HIGH", "--output", "cli,sarif", "--sarif-file", sarif]
    t0 = time.monotonic()
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _, status, ru = os.wait4(proc.pid, 0)
    wall = time.monotonic() - t0
    proc.returncode = os.waitstatus_to_exitcode(status)
    return wall, ru.ru_maxrss * 1024, proc.returncode  # Linux: ru_maxrss in KiB


def findings(sarif):
    try:
        with open(sarif) as fh:
            return sum(len(r.get("results", [])) for r in json.load(fh).get("runs", []))
    except (OSError, ValueError):
        return None


def cmd_run(a):
    tmp = tempfile.mkdtemp(prefix="lacan-bench-")
    res = {"name": a.name, "runs": a.runs, "old": {}, "new": {}}
    for side, binary in (("old", a.old), ("new", a.new)):
        sarif = os.path.join(tmp, f"{side}.sarif")
        _, _, rc = scan(binary, a.corpus, sarif)
        res[side].update(rc=rc, findings=findings(sarif), wall=[], rss=[])
        print(f"sanity {a.name} {side}: rc={rc} findings={res[side]['findings']}", flush=True)
    for i in range(a.runs):
        for side, binary in (("old", a.old), ("new", a.new)):
            wall, rss, _ = scan(binary, a.corpus, os.path.join(tmp, f"{side}-t.sarif"))
            res[side]["wall"].append(round(wall, 3))
            res[side]["rss"].append(rss)
            print(f"run {i + 1}/{a.runs} {a.name} {side}: {wall:.2f}s {rss / 1048576:.1f} MiB", flush=True)
    with open(a.out, "w") as fh:
        json.dump(res, fh, indent=2)


def pct(old, new):
    return (new / old - 1) * 100 if old else 0.0


def cmd_report(a):
    rows, bad = [], []
    for path in a.results:
        with open(path) as fh:
            r = json.load(fh)
        o, n = r["old"], r["new"]
        wo, wn = statistics.median(o["wall"]), statistics.median(n["wall"])
        ro, rn = statistics.median(o["rss"]), statistics.median(n["rss"])
        dw, dr = pct(wo, wn), pct(ro, rn)
        for metric, d in (("median wall", dw), ("peak RSS", dr)):
            if d > a.threshold:
                bad.append(f"{r['name']}: {metric} {d:+.1f}%")
        rows.append(
            f"| {r['name']} | {len(o['wall'])}/{len(n['wall'])} | {wo:.2f}s | {wn:.2f}s | {dw:+.1f}% "
            f"| {ro / 1048576:.1f} MiB | {rn / 1048576:.1f} MiB | {dr:+.1f}% | {o['findings']} → {n['findings']} |"
        )
    out = [
        f"### Scanner benchmark: {a.old_label} → {a.new_label}",
        "",
        "| corpus | runs | median wall old | median wall new | Δ wall | peak RSS old | peak RSS new | Δ RSS | findings |",
        "|---|---|---|---|---|---|---|---|---|",
        *rows,
        "",
        f"Peak RSS is the median of per-run peaks. Threshold: +{a.threshold:g}% on either metric.",
        "",
        ("**Regressions:** " + "; ".join(bad)) if bad else "No regression above the threshold.",
    ]
    text = "\n".join(out) + "\n"
    print(text)
    if a.summary:
        with open(a.summary, "a") as fh:
            fh.write(text)
    return 1 if bad else 0


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--old", required=True)
    r.add_argument("--new", required=True)
    r.add_argument("--corpus", required=True)
    r.add_argument("--name", required=True)
    r.add_argument("--runs", type=int, default=5)
    r.add_argument("--out", required=True)
    s = sub.add_parser("report")
    s.add_argument("results", nargs="+")
    s.add_argument("--threshold", type=float, default=10.0)
    s.add_argument("--summary")
    s.add_argument("--old-label", default="baseline")
    s.add_argument("--new-label", default="candidate")
    a = p.parse_args()
    if a.cmd == "run":
        cmd_run(a)
        return 0
    return cmd_report(a)


if __name__ == "__main__":
    sys.exit(main())
