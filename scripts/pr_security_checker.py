#!/usr/bin/env python3
# ==============================================================================
# SENTINEL CORE // Automated PR Security & Integrity Gatekeeper
# Copyright (c) 2026 Kishan Sah. All Rights Reserved.
# Released under the terms of the MIT License.
# ==============================================================================

import os
import re
import sys
from pathlib import Path
from typing import List, Tuple

# Maximum allowed file size for PRs: 5 MB
MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024

# Harmful binary / executable extensions
HARMFUL_EXTENSIONS = {
    ".exe", ".dll", ".so", ".dylib", ".bin", ".msi", ".scr", ".pif",
    ".com", ".bat", ".cmd", ".vbs", ".iso", ".img", ".vhd", ".jar",
    ".ps1", ".wsf", ".hta"
}

# Non-useful / junk files that clutter the repository
JUNK_PATTERNS = {
    ".ds_store", "thumbs.db", "desktop.ini", "npm-debug.log",
    "yarn-error.log", ".env", ".env.local"
}

JUNK_EXTENSIONS = {
    ".pyc", ".pyo", ".tmp", ".swp", ".bak", ".log", ".orig"
}

# High-risk secret patterns (outside of tests)
SECRET_PATTERNS = [
    (r"AKIA[0-9A-Z]{16}", "Live unmasked AWS Access Key ID"),
    (r"-----BEGIN (?:RSA|EC|OPENSSH|DSA|PGP) PRIVATE KEY-----", "Unencrypted Private Key Block"),
    (r"ghp_[0-9a-zA-Z]{36}", "GitHub Personal Access Token"),
    (r"sk-[0-9a-zA-Z]{48}", "OpenAI Secret API Key"),
]

# Zero-Execution violation check for app/
FORBIDDEN_CALLS = [
    (r"(?<![a-zA-Z0-9_])eval\s*\(", "eval() invocation"),
    (r"(?<![a-zA-Z0-9_])exec\s*\(", "exec() invocation"),
]


def is_ignored_path(path: Path) -> bool:
    """Check if file should be excluded from gatekeeper checks (e.g. git/venv/ignored)."""
    parts = path.parts
    if any(p in {".git", "venv", ".venv", "__pycache__", "node_modules", ".idea", ".vscode"} for p in parts):
        return True
    if path.name in {".DS_Store", "pr_rejection_report.md"} or path.name.startswith("._"):
        return True
    return False


def get_changed_files() -> List[Path]:
    """Get list of files to check from environment or git diff."""
    target_files_env = os.environ.get("PR_CHANGED_FILES", "")
    if target_files_env.strip():
        file_paths = []
        for line in target_files_env.split():
            clean_path = line.strip().strip('"').strip("'")
            if clean_path:
                p = Path(clean_path)
                if not is_ignored_path(p):
                    file_paths.append(p)
        return file_paths

    # Fallback to local git diff against main or HEAD
    import subprocess
    try:
        res = subprocess.run(
            ["git", "diff", "--name-only", "origin/main...HEAD"],
            capture_output=True, text=True, check=False
        )
        if res.returncode == 0 and res.stdout.strip():
            return [Path(p.strip()) for p in res.stdout.splitlines() if p.strip() and not is_ignored_path(Path(p.strip()))]
    except Exception:
        pass

    # If no git diff is available, check all repository tracked files
    workspace = Path(__file__).resolve().parent.parent
    tracked = []
    for root, dirs, files in os.walk(workspace):
        dirs[:] = [d for d in dirs if d not in {".git", "venv", ".venv", "__pycache__", "node_modules", ".idea", ".vscode"}]
        for f in files:
            p = Path(root) / f
            if not is_ignored_path(p):
                tracked.append(p)
    return tracked


def inspect_file(file_path: Path) -> List[Tuple[str, str]]:
    """Inspect a single file for harmful, junk, or policy-violating properties."""
    violations = []
    fname_lower = file_path.name.lower()
    suffix_lower = file_path.suffix.lower()

    # 1. Check for junk/clutter files
    if fname_lower in JUNK_PATTERNS:
        violations.append(("Junk/Non-Useful File", f"Disallowed filename `{file_path.name}` cluttering repository."))
    if suffix_lower in JUNK_EXTENSIONS:
        violations.append(("Junk/Temporary File", f"Disallowed file extension `{suffix_lower}`."))

    # 2. Check for harmful binaries
    if suffix_lower in HARMFUL_EXTENSIONS:
        violations.append(("Harmful Binary Extension", f"Potentially harmful executable file format `{suffix_lower}`."))

    if not file_path.exists():
        return violations

    # 3. Check for oversized files
    try:
        size = file_path.stat().st_size
        if size > MAX_FILE_SIZE_BYTES:
            size_mb = size / (1024 * 1024)
            violations.append(("Oversized File", f"File size ({size_mb:.2f} MB) exceeds maximum 5.0 MB quota."))
    except OSError:
        pass

    # 4. Check for binary magic headers disguised with safe extensions
    try:
        with open(file_path, "rb") as f:
            header = f.read(16)
            if header.startswith(b"MZ") and suffix_lower not in {".exe", ".dll"}:
                violations.append(("Disguised Executable", "Contains Windows PE (MZ) binary header."))
            elif header.startswith(b"\x7fELF") and suffix_lower not in {".elf", ".so"}:
                violations.append(("Disguised Executable", "Contains Linux ELF binary header."))
            elif (header.startswith(b"\xfe\xed\xfa\xce") or header.startswith(b"\xfe\xed\xfa\xcf")
                  or header.startswith(b"\xcf\xfa\xed\xfe")):
                violations.append(("Disguised Executable", "Contains macOS Mach-O binary header."))
    except Exception:
        pass

    # 5. Check code content for Zero-Execution violations & unmasked secrets (outside test fixtures & UI presets)
    is_fixture_or_demo = ("test" in str(file_path).lower() or 
                          "tests/" in str(file_path).replace("\\", "/") or 
                          "templates/" in str(file_path).replace("\\", "/"))
    if file_path.suffix in {".py", ".sh", ".js", ".html", ".md", ".json", ".yaml", ".yml"}:
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()

            # Zero-Execution violation in core engine
            if str(file_path).startswith("app/") or str(file_path).startswith("app\\"):
                for pattern, desc in FORBIDDEN_CALLS:
                    if re.search(pattern, content):
                        violations.append(("Zero-Execution Invariant Violation", f"Found `{desc}` inside `{file_path}`."))

            # Secret check (skip mock test strings and UI demo presets)
            if not is_fixture_or_demo:
                for pattern, desc in SECRET_PATTERNS:
                    # Allow AWS documentation standard dummy token
                    matches = re.findall(pattern, content)
                    real_matches = [m for m in matches if m != "AKIAIOSFODNN7EXAMPLE"]
                    if real_matches:
                        violations.append(("Unmasked Live Secret", f"Found pattern matching `{desc}`."))
        except Exception:
            pass

    return violations


def main():
    files = get_changed_files()
    total_violations = []

    for f in files:
        # Ignore files within .git or venv
        f_str = str(f).replace("\\", "/")
        if "/.git/" in f_str or "/venv/" in f_str or "/.venv/" in f_str:
            continue

        violations = inspect_file(f)
        for category, detail in violations:
            total_violations.append((f, category, detail))

    if not total_violations:
        print("✅ SENTINEL CORE GATEKEEPER: All PR files passed safety and hygiene checks.")
        sys.exit(0)

    # Output formatted rejection message
    print("❌ SENTINEL CORE GATEKEEPER: Prohibited or harmful files detected!")
    print("\n### 🚨 Automated PR Rejection Report")
    print("This pull request was automatically flagged by Sentinel Core's integrity gatekeeper for violating repository safety policies:\n")
    print("| File | Violation Category | Detail |")
    print("| :--- | :--- | :--- |")
    for f, cat, det in total_violations:
        print(f"| `{f}` | **{cat}** | {det} |")

    print("\n> **Resolution Required**: Please remove or clean the flagged files/patterns from your branch, commit your updates, and re-open your pull request.")

    # Write report to markdown file for GitHub Actions to read
    report_file = Path("pr_rejection_report.md")
    with open(report_file, "w", encoding="utf-8") as rf:
        rf.write("## 🚫 Pull Request Automatically Closed by Sentinel Gatekeeper\n\n")
        rf.write("Thank you for your submission. However, this PR contains **prohibited, non-useful, or potentially harmful files** that violate Sentinel Core's security policies:\n\n")
        rf.write("| File | Violation Category | Detail |\n")
        rf.write("| :--- | :--- | :--- |\n")
        for f, cat, det in total_violations:
            rf.write(f"| `{f}` | **{cat}** | {det} |\n")
        rf.write("\n### 📋 Policy Summary\n")
        rf.write("- **No Dangerous Binaries**: Executable files (`.exe`, `.dll`, `.bin`, `.msi`) are strictly prohibited in pull requests.\n")
        rf.write("- **No Junk / Temporary Files**: Operating system clutter (`.DS_Store`, `Thumbs.db`, `*.tmp`, `*.log`, `__pycache__`) must be excluded.\n")
        rf.write("- **Zero-Execution Invariant**: Core code in `app/` must not invoke `eval()` or `exec()`.\n")
        rf.write("- **No Live Secrets**: Never commit unmasked API keys or private keys.\n\n")
        rf.write("For complete submission rules, please review [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`SECURITY.md`](SECURITY.md).\n")

    sys.exit(1)


if __name__ == "__main__":
    main()
