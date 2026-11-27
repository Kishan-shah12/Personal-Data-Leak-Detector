---
name: 💡 Feature Request
about: Suggest a new capability, detection heuristic, or UI improvement
title: "[FEATURE]: "
labels: ["enhancement"]
assignees: []
---

## 💡 Feature Overview
A clear and concise description of the feature or capability you are proposing.

## ❓ Problem Statement / Motivation
Is your feature request related to a problem or limitation?
> *e.g., I'm always frustrated when scanning proprietary cloud tokens because...*

## 🛠️ Proposed Solution & Design
Describe your ideal solution and how it should work in SENTINEL CORE:
- What should the user experience or API response look like?
- Which module does this touch (`app/detector.py`, `app/malware_scanner.py`, `templates/index.html`)?

## 🛡️ Zero-Execution & Safety Considerations
How does this proposed feature preserve the **Zero-Execution In-Memory Quarantine** model?
- Does it require external libraries or subprocesses? (Must be avoided)
- Does it respect the memory bounds (< 25 MB upload, < 60 MB decompression)?

## 🔄 Alternative Approaches Considered
A description of any alternative solutions or workarounds you've evaluated.

## 📌 Additional Context
Add any mockups, references, documentation links, or examples here.
