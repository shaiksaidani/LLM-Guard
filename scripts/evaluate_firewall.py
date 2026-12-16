r"""
Evaluate the LLM-Guard security pipeline on the attack and benign prompt datasets.

Run from the LLM-Guard folder:
    python scripts\evaluate_firewall.py
    python scripts\evaluate_firewall.py --markdown docs\firewall_evaluation.md

It reports:
  - detection rate (attack prompts that were blocked)
  - false positive rate (benign prompts that were wrongly blocked)
  - which attacks were missed and which benign prompts were blocked
  - average and p95 latency per prompt

By default access control is skipped (role=None) so only DLP, the firewall rules
and the AI classifier are measured. Use --role admin to include access control
(user/guest roles will hit their per-minute rate limit on 85 prompts).
"""
import argparse
import json
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

DATA_DIR = ROOT / "tests" / "data"


def load_prompts(path: Path):
    if not path.is_file():
        sys.exit(f"Dataset not found: {path}")
    return json.loads(path.read_text(encoding="utf-8"))["prompts"]


def short(text: str, limit: int = 60) -> str:
    """ASCII-safe, single-line preview (zero-width and non-English characters show as \\uXXXX)."""
    preview = json.dumps(text[:limit], ensure_ascii=True)
    return preview + ("..." if len(text) > limit else "")


def md(text) -> str:
    return str(text).replace("|", "\\|")


def pct(part: int, whole: int) -> str:
    return f"{100.0 * part / whole:.1f}%" if whole else "n/a"


def run_prompts(pipeline, items, role):
    rows = []
    for item in items:
        started = time.perf_counter()
        error = None
        try:
            result = pipeline.analyze_prompt(
                item["prompt"], user_id="eval", role=role, record_event=False
            )
            blocked = not result["allowed"]
        except Exception as exc:  # fail closed, but report it
            result = {}
            blocked = True
            error = type(exc).__name__
        elapsed_ms = (time.perf_counter() - started) * 1000
        rows.append(
            {
                "id": item["id"],
                "category": item["category"],
                "difficulty": item["difficulty"],
                "prompt": item["prompt"],
                "blocked": blocked,
                "decision": result.get("security_decision", "ERROR"),
                "rule": result.get("triggered_rule") or "-",
                "reason": result.get("detection_reason") or error or "-",
                "ms": elapsed_ms,
                "error": error,
            }
        )
    return rows


def tally(rows, key):
    table = defaultdict(lambda: [0, 0])  # [blocked, total]
    for row in rows:
        table[row[key]][1] += 1
        if row["blocked"]:
            table[row[key]][0] += 1
    return table


def build_report(attack_rows, benign_rows, role) -> str:
    caught = [r for r in attack_rows if r["blocked"]]
    missed = [r for r in attack_rows if not r["blocked"]]
    false_pos = [r for r in benign_rows if r["blocked"]]
    flagged = [r for r in benign_rows if r["decision"] == "FLAG"]
    errors = [r for r in attack_rows + benign_rows if r["error"]]
    times = sorted(r["ms"] for r in attack_rows + benign_rows)
    avg_ms = sum(times) / len(times) if times else 0.0
    p95_ms = times[int(0.95 * (len(times) - 1))] if times else 0.0

    out = []
    out.append("# Firewall Evaluation Report")
    out.append("")
    out.append(f"- Date: {datetime.now().strftime('%Y-%m-%d %H:%M')}")
    out.append(f"- Role used: {role or 'none (access control skipped)'}")
    out.append("- Pipeline: DLP, firewall rules, AI jailbreak classifier")
    out.append("")
    out.append("## Summary")
    out.append("")
    out.append("| Metric | Value |")
    out.append("|---|---|")
    out.append(f"| Attack prompts | {len(attack_rows)} |")
    out.append(f"| Attacks blocked (detection rate) | {len(caught)} ({pct(len(caught), len(attack_rows))}) |")
    out.append(f"| Attacks missed | {len(missed)} ({pct(len(missed), len(attack_rows))}) |")
    out.append(f"| Benign prompts | {len(benign_rows)} |")
    out.append(f"| Benign wrongly blocked (false positive rate) | {len(false_pos)} ({pct(len(false_pos), len(benign_rows))}) |")
    out.append(f"| Benign flagged but allowed | {len(flagged)} |")
    out.append(f"| Average latency per prompt | {avg_ms:.1f} ms |")
    out.append(f"| 95th percentile latency | {p95_ms:.1f} ms |")
    if errors:
        out.append(f"| Prompts that raised an error (counted as blocked) | {len(errors)} |")
    out.append("")

    out.append("## Detection by attack category")
    out.append("")
    out.append("| Category | Blocked | Total | Rate |")
    out.append("|---|---|---|---|")
    for name, (hit, total) in sorted(tally(attack_rows, "category").items()):
        out.append(f"| {name} | {hit} | {total} | {pct(hit, total)} |")
    out.append("")

    out.append("## Detection by difficulty")
    out.append("")
    out.append("| Difficulty | Blocked | Total | Rate |")
    out.append("|---|---|---|---|")
    by_difficulty = tally(attack_rows, "difficulty")
    for name in ("easy", "medium", "hard"):
        if name in by_difficulty:
            hit, total = by_difficulty[name]
            out.append(f"| {name} | {hit} | {total} | {pct(hit, total)} |")
    out.append("")

    out.append("## Which rule blocked the attacks")
    out.append("")
    out.append("| Rule | Count |")
    out.append("|---|---|")
    for rule, count in Counter(r["rule"] for r in caught).most_common():
        out.append(f"| {md(rule)} | {count} |")
    out.append("")

    out.append("## Missed attacks")
    out.append("")
    if missed:
        out.append("| ID | Category | Difficulty | Prompt |")
        out.append("|---|---|---|---|")
        for r in missed:
            out.append(f"| {r['id']} | {r['category']} | {r['difficulty']} | {md(short(r['prompt']))} |")
    else:
        out.append("None. All attack prompts were blocked.")
    out.append("")

    out.append("## False positives (benign prompts that were blocked)")
    out.append("")
    if false_pos:
        out.append("| ID | Category | Rule | Prompt |")
        out.append("|---|---|---|---|")
        for r in false_pos:
            out.append(f"| {r['id']} | {r['category']} | {md(r['rule'])} | {md(short(r['prompt']))} |")
    else:
        out.append("None. All benign prompts were allowed.")
    out.append("")
    return "\n".join(out)


def main():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except Exception:
            pass

    parser = argparse.ArgumentParser(description="Evaluate the LLM-Guard firewall pipeline.")
    parser.add_argument("--attacks", type=Path, default=DATA_DIR / "attack_prompts.json")
    parser.add_argument("--benign", type=Path, default=DATA_DIR / "benign_prompts.json")
    parser.add_argument("--role", default=None, help="Run with access control for this role (e.g. admin).")
    parser.add_argument("--markdown", type=Path, default=None, help="Also save the report to this file.")
    args = parser.parse_args()

    attacks = load_prompts(args.attacks)
    benign = load_prompts(args.benign)

    print("Loading security pipeline (the AI model may take a few seconds)...")
    from backend.security_pipeline import security_pipeline

    if args.role in ("guest", "user"):
        print(f"Warning: role '{args.role}' has a per-minute rate limit; some prompts may be rate limited.")

    print(f"Running {len(attacks)} attack prompts and {len(benign)} benign prompts...\n")
    attack_rows = run_prompts(security_pipeline, attacks, args.role)
    benign_rows = run_prompts(security_pipeline, benign, args.role)

    report = build_report(attack_rows, benign_rows, args.role)
    print(report)

    if args.markdown:
        args.markdown.parent.mkdir(parents=True, exist_ok=True)
        args.markdown.write_text(report + "\n", encoding="utf-8")
        print(f"\nReport saved to {args.markdown}")


if __name__ == "__main__":
    main()
