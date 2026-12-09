# CS311 Project (Phase 2): Patch-Based Vulnerability Pattern Inference & RegEx Scanner

**Course:** CS311 — Introduction to Theoretical Computer Science  
**Institution:** Innovation University  
**Reference Paper:** *Inferring Patterns for Taint-Style Vulnerabilities With Security Patches* (Tingyu Song et al., IEEE Access, Vol. 7, pp. 52339–52349, April 2019 — DOI: `10.1109/ACCESS.2019.2911592`)

---

## 1. Overview
Taint-style vulnerabilities (such as buffer overflows in `memcpy`, `strcpy`, and `sprintf`) occur when untrusted user input (**Source**) reaches a sensitive function (**Sink**) without proper validation (**Sanitization**). Traditional pattern-mining tools often miss rare vulnerabilities because they only extract high-frequency patterns from existing codebases.

This project provides a simplified Python simulation of the paper's approach:
1. **Sanitization Extraction:** Parses security patch `diff` lines (`+`) using Regular Expressions to extract newly added `if` safety checks.
2. **RegEx Rule Representation:** Models untrusted input sources (e.g., `char*`, packet inputs) and length bounds checks (`len`) as regular expressions.
3. **Static Code Scanning:** Scans C-like code snippets to flag risky sinks that receive untrusted input without a matching bounds check.

---

## 2. Connection to CS311 (Theoretical Computer Science)
- **Regular Expressions (`re`):** Used to define formal matching patterns for patch `diff` additions (`^\+\s*if\s*\((.+)\)`), untrusted input declarations, and length validation conditions.
- **Abstraction & Formal Modeling:** Demonstrates how theoretical pattern matching is applied in static program analysis to detect missing safety predicates along execution paths.

---

## 3. Repository Structure
```text
├── patch_regex_scanner.py   # Main Python script (patch parser, RegEx rules, and test cases)
└── README.md                # Project documentation and usage guide
```

---

## 4. How to Run
### Prerequisites
- Python 3.8 or higher (uses only built-in standard libraries: `re`, `dataclasses`, `typing`).

### Execution
Run the script from your terminal or VS Code:
```bash
python patch_regex_scanner.py
```

### Expected Output
```text
[PATCH-PHP-01] Extracted sanitization checks: ['req_len >= buf_len - 1']
TC-1 Vulnerable (No Check): status=FLAGGED (expected=FLAGGED) | details={'has_source_like_input': True, 'has_bounds_check': False, 'potential_bugs': [{'line': 3, 'code': 'memcpy(buf, user_input, req_len);'}]}
TC-2 Patched (Has Length Check): status=SAFE (expected=SAFE) | details={'has_source_like_input': True, 'has_bounds_check': True, 'potential_bugs': []}
TC-3 Safe Internal Constant: status=SAFE (expected=SAFE) | details={'has_source_like_input': False, 'has_bounds_check': False, 'potential_bugs': []}
```

---

## 5. Test Cases Summary
| Test Case | Description | Expected Result |
| :--- | :--- | :--- |
| **TC-1 Vulnerable** | Untrusted `user_input` reaches `memcpy` with no length check. | `FLAGGED` |
| **TC-2 Patched** | Adds `if (req_len >= max_len - 1) { return; }` before `memcpy`. | `SAFE` |
| **TC-3 Safe Constant** | Copies a fixed internal string literal (`"OK"`) with no external input. | `SAFE` |

---

## 6. Limitations
- Uses simplified line-based RegEx matching rather than full Control Flow Graph (CFG) and Program Dependence Graph (PDG) traversal as in the full research system.
- Relies on a predefined list of sensitive sink functions (`memcpy`, `strcpy`, `sprintf`).
