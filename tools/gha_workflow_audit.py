r"""[SAFETY: read-only] gha_workflow_audit — audit OFFLINE file workflow
GitHub Actions (.github/workflows/*.yml|*.yaml) untuk vektor serangan
supply chain CI/CD. TANPA jaringan.

BATASAN TERSADAR (dicatat juga di meta): ini BUKAN parser YAML penuh
— pemeriksaan baris-basis bisa meleset pada konstruksi tidak lazim
(flow style, anchor, alias). Semua verdict = LEAD utk diverifikasi
manusia; baris yang tak terurai tidak pernah dianggap "bersih" —
file yang tidak terbaca = exit 2.

Input -> mekanisme -> output:
  - Input : --dir .github/workflows (atau --file workflow tunggal).
  - Mekanisme: baris-basis — deteksi `uses:`, blok `run:`, nilai
            `permissions:`, dan trigger `pull_request_target`.
  - Output: temuan {check, severity, file, line, detail} + stats.

Cek:
  unpinned-action    (medium) : uses: owner/repo@REF dengan REF bukan
                                SHA 40-hex (tag = medium).
  unpinned-action-branch (high): REF bentuk cabang (main/master/
                                refs/heads) — bisa berubah tiap push.
  script-injection   (high)   : blok run: memakai ${{ github.event.* }}
                                atau github.head_ref (kontrol penyerang
                                pada pull_request/push event).
  permissions-write-all (high) : `permissions: write-all` — token CI
                                dapat menulis repo penuh.
  pr-target-trigger  (medium) : workflow memicu pull_request_target DAN
                                punya run: — pola pwn-request; perlu
                                verifikasi manual apakah checkout PR
                                head dieksekusi.
  pr-target-checkout-head (high): workflow pull_request_target yang
                                men-checkout kode PR (ref/repository
                                dari pull_request.head, head_ref, atau
                                refs/pull/) — kode penyerang jalan dgn
                                token & secret repo target.
  secret-in-run      (medium) : ${{ secrets.* }} diinterpolasi langsung
                                ke shell (risiko bocor via echo/ps/
                                error message); pola aman = mapping
                                env:.

Fail-closed: --dir/--file tidak ada, atau NOL file .yml/.yaml ditemukan
-> exit 2.

Exit: 0 bersih; 1 ada temuan >= --fail-on (default medium); 2 error.

GitHub Actions: --annotate mencetak workflow command (::error/::warning
per temuan, tampil di tab PR "Files changed"); --summary FILE menulis
tabel Markdown (mis. $GITHUB_STEP_SUMMARY). Dipakai oleh action.yml di
root repo.

Pemakaian:
  python tools/gha_workflow_audit.py --dir .github/workflows
  python tools/gha_workflow_audit.py --file wf.yml --fail-on high
  python tools/gha_workflow_audit.py --dir .github/workflows --annotate
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SCHEMA = "secai.gha-workflow-audit/1"
MAX_FILE_BYTES = 1 * 1024 * 1024

_USES_RE = re.compile(r"^\s*(?:-\s+)?uses:\s*(\S+)\s*(?:#.*)?$")
_RUN_INLINE_RE = re.compile(r"^\s*(?:-\s+)?run:\s*(\S.*?)?\s*$")
_PERM_RE = re.compile(r"^\s*permissions:\s*(\S.*)?$")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$", re.I)
_INJECT_RE = re.compile(r"\$\{\{\s*github\.(event|head_ref)", re.I)
_SECRET_RE = re.compile(r"\$\{\{\s*secrets\.", re.I)
# ref:/repository: yang menunjuk ke kode PR (bukan base repo)
_PR_HEAD_RE = re.compile(
    r"^\s*(?:-\s+)?(?:ref|repository):\s*.*("
    r"github\.event\.pull_request\.head\.|github\.head_ref|"
    r"refs/pull/)", re.I)
_BRANCH_RE = re.compile(
    r"^(refs/heads/|main$|master$|develop$|dev$|release)", re.I)
_LOCAL_ACT = (".", "docker://")


def audit_workflow(text: str, rel: str) -> tuple[list[dict],
                                                 list[str]]:
    """Satu file workflow -> (temuan, catatan batasan)."""
    findings: list[dict] = []
    notes: list[str] = []
    lines = text.splitlines()

    has_run = any("run:" in ln for ln in lines)
    has_pr_target = "pull_request_target" in "\n".join(lines)

    head_lines: list[int] = []
    run_indent = -1
    run_content_indent: "int | None" = None
    in_run_block = False
    for idx, line in enumerate(lines, 1):
        stripped = line.strip()

        # ---- blok run: | / > dan run: inline ----
        if in_run_block:
            indent = len(line) - len(line.lstrip())
            if not stripped:
                continue
            if run_content_indent is None:
                run_content_indent = indent  # YAML: baris konten pertama
            if indent >= run_content_indent:
                content = line
            else:
                in_run_block = False
                continue  # dedent = akhir blok; proses ulang normal
            if _INJECT_RE.search(content):
                findings.append({
                    "check": "script-injection", "severity": "high",
                    "file": rel, "line": idx,
                    "detail": "github.event/head_ref expression "
                              "interpolated into a shell run block "
                              "(attacker-controlled); pass it through "
                              "env: instead",
                })
            if _SECRET_RE.search(content):
                findings.append({
                    "check": "secret-in-run", "severity": "medium",
                    "file": rel, "line": idx,
                    "detail": "${{ secrets.* }} interpolated directly "
                              "into the shell (can leak via logs/ps); "
                              "pass it through env: instead",
                })
            continue

        m = _RUN_INLINE_RE.match(line)
        if m:
            value = m.group(1) or ""
            if value and value[0] in "|>":
                run_indent = len(line) - len(line.lstrip())
                run_content_indent = None
                in_run_block = True
                continue
            if _INJECT_RE.search(value):
                findings.append({
                    "check": "script-injection", "severity": "high",
                    "file": rel, "line": idx,
                    "detail": "github.event/head_ref expression "
                              "interpolated into an inline run: "
                              "(attacker-controlled); pass it through "
                              "env: instead",
                })
            if _SECRET_RE.search(value):
                findings.append({
                    "check": "secret-in-run", "severity": "medium",
                    "file": rel, "line": idx,
                    "detail": "${{ secrets.* }} interpolated directly "
                              "into the shell (can leak via logs/ps); "
                              "pass it through env: instead",
                })
            continue

        # ---- checkout of PR code (dinilai di akhir, butuh trigger) ----
        if _PR_HEAD_RE.match(line):
            head_lines.append(idx)

        # ---- uses: ----
        m = _USES_RE.match(line)
        if m:
            ref = m.group(1)
            if ref.startswith("docker://"):
                continue
            if ref.startswith(_LOCAL_ACT) and "@" not in ref:
                continue  # action lokal repo
            if "@" in ref:
                _, ver = ref.rsplit("@", 1)
                if not _SHA_RE.match(ver):
                    sev = "high" if _BRANCH_RE.search(ver) else "medium"
                    findings.append({
                        "check": "unpinned-action" +
                                 ("-branch" if sev == "high" else ""),
                        "severity": sev, "file": rel, "line": idx,
                        "detail": f"{ref}: ref '{ver}' is not a "
                                  "40-hex commit SHA (mutable)",
                    })
            continue

        # ---- permissions ----
        m = _PERM_RE.match(line)
        if m and (m.group(1) or "").strip() == "write-all":
            findings.append({
                "check": "permissions-write-all", "severity": "high",
                "file": rel, "line": idx,
                "detail": "permissions: write-all gives "
                          "GITHUB_TOKEN write access to the whole repo",
            })
            continue

    if has_pr_target:
        for ln in head_lines:
            findings.append({
                "check": "pr-target-checkout-head", "severity": "high",
                "file": rel, "line": ln,
                "detail": "pull_request_target workflow checks out "
                          "pull-request code (head ref/repo); anything "
                          "it runs gets the target repo's token and "
                          "secrets",
            })
    if has_pr_target and has_run:
        findings.append({
            "check": "pr-target-trigger", "severity": "medium",
            "file": rel, "line": 0,
            "detail": "pull_request_target trigger and run: steps in "
                      "the same file (pwn-request pattern); verify by "
                      "hand whether pull-request code is executed",
        })
    notes.append("line-based scanner, not a full YAML parser: unusual "
                 "constructs can slip through; every finding is a "
                 "lead for a human to verify")
    return findings, notes


def _gh_escape(value: str, prop: bool = False) -> str:
    """Escape untuk GitHub workflow command (data / properti)."""
    value = (value.replace("%", "%25").replace("\r", "%0D")
             .replace("\n", "%0A"))
    if prop:
        value = value.replace(":", "%3A").replace(",", "%2C")
    return value


def annotations(findings: list[dict]) -> list[str]:
    """Temuan -> baris ::error/::warning (high = error, medium = warning)."""
    out = []
    for f in findings:
        level = "error" if f["severity"] == "high" else "warning"
        props = [f"file={_gh_escape(f['file'], True)}"]
        if f.get("line"):
            props.append(f"line={f['line']}")
        props.append(f"title={_gh_escape('secai ' + f['check'], True)}")
        out.append(f"::{level} {','.join(props)}::"
                   f"{_gh_escape(f['detail'])}")
    return out


def summary_markdown(findings: list[dict], scanned: int) -> str:
    """Tabel Markdown utk $GITHUB_STEP_SUMMARY."""
    lines = ["### secai workflow audit", "",
             f"{scanned} workflow file(s) scanned, "
             f"{len(findings)} finding(s). Every finding is a lead to "
             "verify, not a proven vulnerability.", ""]
    if findings:
        lines += ["| Severity | Check | File | Line | Detail |",
                  "|---|---|---|---|---|"]
        for f in sorted(findings, key=lambda x: (
                x["severity"] != "high", x["file"], x["line"])):
            detail = f["detail"].replace("|", "\\|")
            lines.append(f"| {f['severity']} | `{f['check']}` | "
                         f"`{f['file']}` | {f['line'] or '-'} | "
                         f"{detail} |")
    return "\n".join(lines) + "\n"


def _iter_files(args: argparse.Namespace) -> list[Path]:
    if args.file:
        p = Path(args.file)
        if not p.exists():
            raise FileNotFoundError(f"{args.file}: not found")
        return [p]
    d = Path(args.dir)
    if not d.is_dir():
        raise FileNotFoundError(f"{args.dir}: not a directory")
    files = sorted(p for p in d.iterdir()
                   if p.suffix.lower() in (".yml", ".yaml")
                   and p.is_file())
    if not files:
        raise FileNotFoundError(f"{args.dir}: no .yml/.yaml files")
    return files


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="Audit OFFLINE workflow GitHub Actions utk risiko "
                    "supply chain CI/CD — nol jaringan, read-only")
    ap.add_argument("--dir", help="direktori workflow "
                                  "(mis. .github/workflows)")
    ap.add_argument("--file", help="satu file workflow")
    ap.add_argument("--fail-on", choices=["medium", "high"],
                    default="medium")
    ap.add_argument("--out", help="tulis hasil JSON ke file ini")
    ap.add_argument("--annotate", action="store_true",
                    help="cetak anotasi GitHub Actions (::error / "
                         "::warning) alih-alih JSON di stdout")
    ap.add_argument("--summary", help="tulis ringkasan Markdown ke file "
                                      "ini (di-append), mis. "
                                      "$GITHUB_STEP_SUMMARY")
    args = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    if not args.dir and not args.file:
        print("ERROR: wajib --dir atau --file", file=sys.stderr)
        return 2

    try:
        files = _iter_files(args)
    except (FileNotFoundError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    findings: list[dict] = []
    notes: list[str] = []
    scanned = 0
    for path in files:
        if path.stat().st_size > MAX_FILE_BYTES:
            print(f"ERROR: {path} > {MAX_FILE_BYTES} byte",
                  file=sys.stderr)
            return 2
        text = path.read_text(encoding="utf-8", errors="replace")
        rel = str(path).replace("\\", "/")
        f, n = audit_workflow(text, rel)
        findings.extend(f)
        if n and not notes:
            notes = n
        scanned += 1

    stats = {"files_scanned": scanned,
             "findings_by_check": {}}
    for f in findings:
        key = f["check"]
        stats["findings_by_check"][key] = \
            stats["findings_by_check"].get(key, 0) + 1
    order = {"high": 0, "medium": 1}
    result = {
        "schema": SCHEMA,
        "findings": findings,
        "stats": stats,
        "notes": notes,
        "meta": {"fail_on": args.fail_on,
                 "source": "internal design"},
    }
    out = json.dumps(result, ensure_ascii=False, sort_keys=True,
                     indent=2)
    if args.out:
        Path(args.out).write_text(out + "\n", encoding="utf-8")
    if args.annotate:
        for line in annotations(findings):
            print(line)
    elif not args.out:
        print(out)
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as fh:
            fh.write(summary_markdown(findings, scanned))
    gate = order[args.fail_on]
    hit = any(order[f["severity"]] <= gate for f in findings)
    return 1 if hit else 0


if __name__ == "__main__":
    sys.exit(main())
