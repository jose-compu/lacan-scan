#!/usr/bin/env python3
"""Scanner benchmark: baseline vs candidate lacan binary on one corpus.

Usage:
  bench_daily.py run --old BIN --new BIN --corpus DIR --name NAME [--runs 5] [--timeout 900] --out FILE.json
  bench_daily.py report RESULT.json... [--threshold 10] [--fixed-baseline FILE.json] [--fixed-factor 1.5] [--summary FILE.md]
"""
import argparse, json, os, signal, statistics, subprocess, sys, tempfile, time


def scan(binary, corpus, sarif, timeout=None):
    cmd = [binary, "scan", corpus, "--fail-on", "HIGH", "--output", "cli,sarif", "--sarif-file", sarif]
    t0 = time.monotonic()
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    timed_out = False
    while True:
        pid, status, ru = os.wait4(proc.pid, os.WNOHANG)
        if pid != 0:
            wall = time.monotonic() - t0
            rc = os.waitstatus_to_exitcode(status)
            return wall, ru.ru_maxrss * 1024, rc, timed_out
        if timeout is not None and (time.monotonic() - t0) >= timeout:
            timed_out = True
            try:
                proc.send_signal(signal.SIGKILL)
            except OSError:
                pass
            _, status, ru = os.wait4(proc.pid, 0)
            wall = time.monotonic() - t0
            rc = os.waitstatus_to_exitcode(status)
            return wall, ru.ru_maxrss * 1024, rc, timed_out
        time.sleep(0.2)


def findings(sarif):
    try:
        with open(sarif) as fh:
            return sum(len(r.get("results", [])) for r in json.load(fh).get("runs", []))
    except (OSError, ValueError):
        return None


def cmd_run(a):
    tmp = tempfile.mkdtemp(prefix="lacan-bench-")
    res = {"name": a.name, "runs": a.runs, "timeout": a.timeout, "old": {}, "new": {}}
    for side, binary in (("old", a.old), ("new", a.new)):
        sarif = os.path.join(tmp, f"{side}.sarif")
        wall, rss, rc, timed_out = scan(binary, a.corpus, sarif, timeout=a.timeout)
        res[side].update(
            rc=rc,
            findings=None if timed_out else findings(sarif),
            wall=[],
            rss=[],
            timed_out=timed_out,
        )
        if timed_out:
            res[side]["wall"].append(round(wall, 3))
            res[side]["rss"].append(rss)
            print(f"sanity {a.name} {side}: TIMED OUT after {wall:.1f}s ({rss / 1048576:.1f} MiB)", flush=True)
        else:
            print(f"sanity {a.name} {side}: rc={rc} findings={res[side]['findings']}", flush=True)
    for i in range(a.runs):
        for side, binary in (("old", a.old), ("new", a.new)):
            if res[side]["timed_out"]:
                continue
            wall, rss, _, timed_out = scan(binary, a.corpus, os.path.join(tmp, f"{side}-t.sarif"), timeout=a.timeout)
            res[side]["wall"].append(round(wall, 3))
            res[side]["rss"].append(rss)
            if timed_out:
                res[side]["timed_out"] = True
                print(f"run {i + 1}/{a.runs} {a.name} {side}: TIMED OUT after {wall:.1f}s ({rss / 1048576:.1f} MiB)", flush=True)
            else:
                print(f"run {i + 1}/{a.runs} {a.name} {side}: {wall:.2f}s {rss / 1048576:.1f} MiB", flush=True)
    with open(a.out, "w") as fh:
        json.dump(res, fh, indent=2)


def pct(old, new):
    return (new / old - 1) * 100 if old else 0.0


def cmd_report(a):
    fixed = None
    ref_label = "ref"
    if a.fixed_baseline and os.path.exists(a.fixed_baseline):
        with open(a.fixed_baseline) as fh:
            fixed = json.load(fh)
            ref_label = fixed.get("reference", "ref")
    rows, bad = [], []
    for path in sorted(a.results):
        with open(path) as fh:
            r = json.load(fh)
        name = r["name"]
        o, n = r["old"], r["new"]
        wo = statistics.median(o["wall"]) if o.get("wall") else 0.0
        wn = statistics.median(n["wall"]) if n.get("wall") else 0.0
        ro = statistics.median(o["rss"]) if o.get("rss") else 0.0
        rn = statistics.median(n["rss"]) if n.get("rss") else 0.0
        o_to = o.get("timed_out", False)
        n_to = n.get("timed_out", False)
        if n_to:
            bad.append(f"{name}: candidate timed out (>{r.get('timeout', '?')}s)")
        dw = pct(wo, wn) if (wo and not o_to and not n_to) else 0.0
        dr = pct(ro, rn) if (ro and not o_to and not n_to) else 0.0
        if not o_to and not n_to:
            for metric, d in (("median wall", dw), ("peak RSS", dr)):
                if d > a.threshold:
                    bad.append(f"{name}: {metric} {d:+.1f}% vs {a.old_label}")
        ref_w_str, ref_r_str = "-", "-"
        if fixed and name in fixed.get("corpora", {}):
            ref = fixed["corpora"][name]
            rw = ref["wall_s"]
            rr = ref["rss_mib"] * 1048576.0
            if rw > 0 and wn > 0:
                fw = wn / rw
                ref_w_str = f"{fw:.2f}x ({rw:.1f}s)"
                if fw > a.fixed_factor:
                    bad.append(f"{name}: median wall {fw:.2f}x vs {ref_label} (limit {a.fixed_factor:.2f}x)")
            if rr > 0 and rn > 0:
                fr = rn / rr
                ref_r_str = f"{fr:.2f}x ({ref['rss_mib']:.1f} MiB)"
                if fr > a.fixed_factor:
                    bad.append(f"{name}: peak RSS {fr:.2f}x vs {ref_label} (limit {a.fixed_factor:.2f}x)")
        wo_s = f">{wo:.0f}s (timeout)" if o_to else f"{wo:.2f}s"
        wn_s = f">{wn:.0f}s (timeout)" if n_to else f"{wn:.2f}s"
        dw_s = "timeout" if (o_to or n_to) else f"{dw:+.1f}%"
        dr_s = "timeout" if (o_to or n_to) else f"{dr:+.1f}%"
        rows.append(
            f"| {name} | {len(o['wall'])}/{len(n['wall'])} | {wo_s} | {wn_s} | {dw_s} | {ref_w_str} "
            f"| {ro / 1048576:.1f} MiB | {rn / 1048576:.1f} MiB | {dr_s} | {ref_r_str} | {o['findings']} -> {n['findings']} |"
        )
    out = [
        f"### Scanner benchmark: {a.old_label} -> {a.new_label} (ref: {ref_label})",
        "",
        f"| corpus | runs | wall old | wall new | delta prev | wall vs {ref_label} | RSS old | RSS new | delta prev | RSS vs {ref_label} | findings |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
        *rows,
        "",
        f"Peak RSS is the median of per-run peaks. Thresholds: +{a.threshold:g}% vs {a.old_label}, >{a.fixed_factor:g}x vs {ref_label}, or per-scan timeout.",
        "",
        ("**Regressions:** " + "; ".join(bad)) if bad else "No regression above the thresholds.",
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
    r.add_argument("--timeout", type=int, default=900)
    r.add_argument("--out", required=True)
    s = sub.add_parser("report")
    s.add_argument("results", nargs="+")
    s.add_argument("--threshold", type=float, default=10.0)
    s.add_argument("--fixed-baseline")
    s.add_argument("--fixed-factor", type=float, default=1.5)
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
