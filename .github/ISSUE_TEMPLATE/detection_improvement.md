---
name: 🎯 Detection Rule Improvement (False Positive / False Negative)
about: Report a missed data leak / malware pattern or a false detection on benign code
title: "[DETECTION]: "
labels: ["detection-rules", "heuristics"]
assignees: []
---

## 🎯 Detection Classification
- [ ] **False Positive**: Benign text or file was incorrectly flagged as malicious / leak.
- [ ] **False Negative**: Sensitive credential or weaponized pattern was missed by the scanner.
- [ ] **Entropy Calibration**: Shannon entropy threshold was too sensitive or not sensitive enough.

## 🏷️ Threat / Leak Category
- [ ] Cloud API Key (AWS, GCP, Azure, OpenAI, etc.)
- [ ] PII / Financial (Credit card, Social Security, Private Key)
- [ ] Invisible Unicode / Steganography (Zero-width chars, RLO override)
- [ ] Disguised Executable / Binary Header (PE, ELF, Mach-O)
- [ ] Weaponized Macro / Script (VBA, PowerShell, Reverse shell, Wiper)

## 🧪 Safe Sanitized Sample
> [!WARNING]
> **DO NOT post real active credentials or live weaponized malware droppers.**
> Obfuscate credentials (e.g., replace characters with `X` or dummy tokens) while preserving the format.

```text
Paste sanitized test snippet here
```

## 📊 Current Detection Result
What did Sentinel Core report for this sample?
- **Risk Score**: `[e.g., 0/100]`
- **Flagged Findings**: `[None or list of false findings]`

## 🎯 Desired Detection Result
What should Sentinel Core have reported?
- **Expected Status**: `[e.g., HIGH RISK - OpenAI Secret Key Detected]`
- **Recommended Regex / Heuristic Fix**: `[Optional suggestion]`
