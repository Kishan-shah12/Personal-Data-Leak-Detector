<!-- 
  SENTINEL CORE // Pull Request Template
  Thank you for contributing! Please fill out the sections below.
-->

## 📝 Summary of Changes
Provide a clear, concise overview of what this pull request modifies, adds, or fixes.

Fixes / Closes #(issue_number) *(if applicable)*

---

## 🏷️ Type of Change
Select all that apply:
- [ ] 🐛 **Bug Fix** (Non-breaking fix addressing an unexpected issue)
- [ ] 🎯 **Detection Heuristic** (New secret pattern, malware signature, or entropy tuning)
- [ ] 🚀 **New Feature** (Non-breaking capability enhancement)
- [ ] 🎨 **UI / 3D Visualization** (Enhancement to Three.js shield, audio, or responsive CSS)
- [ ] 📚 **Documentation** (Guides, architectural diagrams, README, security docs)
- [ ] ⚡ **Performance / Refactor** (Speed improvements without changing detection logic)

---

## 🛡️ Zero-Execution & System Safety Checklist (Mandatory)
Before submitting, verify that your changes adhere strictly to Sentinel Core's safety invariants:
- [ ] **Zero Execution**: This PR does **NOT** introduce any `eval()`, `exec()`, `os.system()`, or `subprocess` calls on untrusted payloads.
- [ ] **In-Memory Volatility**: Files are processed in memory buffers (`io.BytesIO`) without persisting unquarantined data to disk.
- [ ] **Decompression Bounds**: Any archive parsing logic strictly enforces the 60 MB uncompressed cap and 100:1 ratio limit.
- [ ] **Path Sanitization**: Filename inputs pass through normalization stripping `../` directory traversal attempts.
- [ ] **No Real Secrets/Malware**: Test fixtures use synthetic mocks or the harmless standard EICAR string.

---

## 🧪 Testing & Verification
Describe the tests you ran to verify your changes:
- [ ] Ran automated test suite locally:
  ```bash
  python3 -m unittest discover -s tests -v
  ```
- [ ] All unit tests passed (`16/16 OK` or higher).
- [ ] Added new test cases in `tests/test_scanner.py` covering the new behavior.

---

## ✍️ Developer Certificate of Origin (DCO) Sign-off
- [ ] I certify that this contribution adheres to the [DCO policy](CONTRIBUTING.md#developer-certificate-of-origin-dco) and is submitted under the project's [MIT License](LICENSE).
- [ ] My commits are signed off (`git commit -s`).
