import re
from dataclasses import dataclass
from typing import List, Dict, Optional


@dataclass
class PatchSample:
    sample_id: str
    diff_lines: List[str]
    target_code_lines: List[str]


def extract_sanitization_checks(diff_lines: List[str]) -> List[str]:
    """Step 1: Find newly added 'if' checks in patch diff (+ lines)."""
    checks = []
    if_pattern = re.compile(r"^\+\s*if\s*\((.+)\)")
    for line in diff_lines:
        match = if_pattern.match(line.strip())
        if match:
            checks.append(match.group(1).strip())
    return checks


def find_sinks(code_lines: List[str], known_sinks: List[str]) -> List[tuple]:
    """Step 2 & 3 (simplified simulation): Locate risky sink calls in code."""
    sink_regex = re.compile(r"\b(" + "|".join(map(re.escape, known_sinks)) + r")\s*\(")
    findings = []
    for idx, line in enumerate(code_lines, start=1):
        if sink_regex.search(line):
            findings.append((idx, line.strip()))
    return findings


def build_regex_rules() -> Dict[str, re.Pattern]:
    """Step 4: Representative RegEx patterns inspired by source/check matching."""
    return {
        "untrusted_char_ptr_source": re.compile(r".*\b(char\s*\*|recv|payload|user_input)\b.*"),
        "length_bound_check": re.compile(r".*\b\w*len\w*\s*(>=|>|<=|<|==)\s*.*"),
    }


def scan_code_for_missing_check(
    code_lines: List[str],
    known_sinks: List[str],
    rules: Dict[str, re.Pattern],
) -> Dict[str, object]:
    """Check if a risky sink appears without a matching length/bounds check nearby."""
    has_source_like_input = any(rules["untrusted_char_ptr_source"].search(l) for l in code_lines)
    has_bounds_check = any(rules["length_bound_check"].search(l) for l in code_lines)
    sinks = find_sinks(code_lines, known_sinks)

    potential_bugs = []
    if has_source_like_input and not has_bounds_check:
        for line_no, sink_line in sinks:
            potential_bugs.append({"line": line_no, "code": sink_line})

    return {
        "has_source_like_input": has_source_like_input,
        "has_bounds_check": has_bounds_check,
        "potential_bugs": potential_bugs,
    }


def run_simulation() -> None:
    sinks = ["memcpy", "strcpy", "sprintf"]
    rules = build_regex_rules()

    sample_patch = PatchSample(
        sample_id="PATCH-PHP-01",
        diff_lines=[
            "- memcpy(dst, src, req_len);",
            "+ if (req_len >= buf_len - 1) { return -1; }",
            "+ memcpy(dst, src, req_len);",
        ],
        target_code_lines=[],
    )
    learned_checks = extract_sanitization_checks(sample_patch.diff_lines)
    print(f"[{sample_patch.sample_id}] Extracted sanitization checks: {learned_checks}")

    test_cases: List[tuple[str, List[str], Optional[str]]] = [
        (
            "TC-1 Vulnerable (No Check)",
            [
                "char *user_input = get_packet();",
                "int req_len = get_len();",
                "memcpy(buf, user_input, req_len);",
            ],
            "FLAGGED",
        ),
        (
            "TC-2 Patched (Has Length Check)",
            [
                "char *user_input = get_packet();",
                "int req_len = get_len();",
                "if (req_len >= max_len - 1) { return; }",
                "memcpy(buf, user_input, req_len);",
            ],
            "SAFE",
        ),
        (
            "TC-3 Safe Internal Constant",
            [
                "char fixed_buf[16];",
                "strcpy(fixed_buf, \"OK\");",
            ],
            "SAFE",
        ),
    ]

    for name, lines, expected in test_cases:
        res = scan_code_for_missing_check(lines, sinks, rules)
        status = "FLAGGED" if res["potential_bugs"] else "SAFE"
        print(f"{name}: status={status} (expected={expected}) | details={res}")


if __name__ == "__main__":
    run_simulation()