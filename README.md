# gradiocheck

**Gradio & Streamlit App Security Auditor** — static analysis for ML web app security issues.

Gradio apps have had multiple CVEs (SSRF, file traversal, arbitrary file reads). Trail of Bits found 8 high-severity issues in Gradio 5. No static analyzer existed to catch these patterns in YOUR code — until now.

Zero dependencies. Single file. Python 3.9+.

## Why?

Gradio and Streamlit make it trivially easy to create ML web apps. But that ease comes with security risks:

- `share=True` without auth exposes your app to the internet
- `allowed_paths=["/"]` lets users access any file
- `eval()` in handlers enables arbitrary code execution  
- Hardcoded API keys get committed to git
- `FileExplorer` with broad globs exposes sensitive files

These patterns slip through code review because they look normal.

## Installation

```bash
curl -O https://raw.githubusercontent.com/kriskimmerle/gradiocheck/main/gradiocheck.py
chmod +x gradiocheck.py
```

## Usage

```bash
# Scan a Gradio/Streamlit app
python3 gradiocheck.py app.py

# Scan a directory
python3 gradiocheck.py ./src/

# CI mode
python3 gradiocheck.py *.py --check --min-score 80

# JSON output
python3 gradiocheck.py app.py --json

# Verbose with details
python3 gradiocheck.py app.py -v
```

## Rules

### Gradio-specific (GC)

| Rule | Severity | Description |
|------|----------|-------------|
| **GC01** | CRITICAL-MEDIUM | `share=True` without authentication |
| **GC02** | MEDIUM | `show_error=True` exposes stack traces |
| **GC03** | CRITICAL | Overly permissive `allowed_paths` |
| **GC04** | HIGH | Server binds to `0.0.0.0` (all interfaces) |
| **GC05** | CRITICAL-HIGH | `FileExplorer` with wide glob or sensitive root |
| **GC06** | MEDIUM | `live=True` causes execution on every keystroke |
| **GC07** | LOW | `queue()` without size limits |

### Streamlit-specific (SC)

| Rule | Severity | Description |
|------|----------|-------------|
| **SC01** | INFO | `st.secrets` accessed |
| **SC02** | LOW | Deprecated `experimental_*` APIs |
| **SC03** | MEDIUM | `allow_output_mutation=True` (shared state risk) |
| **SC04** | MEDIUM | `file_uploader` without type restriction |

### Common (CC)

| Rule | Severity | Description |
|------|----------|-------------|
| **CC01** | CRITICAL-HIGH | Dangerous functions (`eval`, `exec`, `pickle`, `subprocess` with shell) |
| **CC02** | MEDIUM | Path operations with user-controlled variables |
| **CC03** | CRITICAL | Hardcoded secrets (10 patterns: GitHub, OpenAI, AWS, etc.) |

## Example Output

### Vulnerable app

```
============================================================
app.py (Gradio) — F (20/100)
============================================================

  [CRITICAL]
    GC01 share=True without authentication (line 12)
    GC03 Overly permissive allowed_paths: '/' (line 12)
    CC01 Dangerous function: eval (line 8)
    CC03 Hardcoded secret: OpenAI API Key (line 3)

  [HIGH]
    GC04 Server binds to all interfaces (0.0.0.0) (line 12)
    CC01 Dangerous function: subprocess.run (line 9)

  Summary: 4 critical, 2 high, 1 medium
```

### Secure app

```
============================================================
app.py (Gradio) — A+ (100/100)
============================================================
  No issues found!
```

## CVE Coverage

gradiocheck helps prevent issues like:

- **CVE-2024-1561**: File read vulnerabilities via component functions
- **CVE-2023-51449**: SSRF and path traversal via `/file` route
- **CVE-2023-34239**: Arbitrary file read and URL proxying
- **Trail of Bits findings**: SSRF, XSS, arbitrary file leaks

## Comparison

| Feature | gradiocheck | Bandit | Semgrep |
|---------|-------------|--------|---------|
| Zero deps | ✅ | ❌ | ❌ |
| Gradio-specific | ✅ | ❌ | ❌ |
| Streamlit-specific | ✅ | ❌ | ❌ |
| share=True detection | ✅ | ❌ | ❌ |
| allowed_paths audit | ✅ | ❌ | ❌ |
| FileExplorer checks | ✅ | ❌ | ❌ |

## License

MIT
