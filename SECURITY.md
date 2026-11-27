# 🛡️ Security Policy // SENTINEL CORE

> **Commitment to Safety**: SENTINEL CORE was built from the ground up to inspect potentially hostile, untrusted, and weaponized data **without compromising the host system**. We treat security vulnerabilities with the highest priority.

This policy outlines how security is architected into the system, how to responsibly report vulnerabilities, and what you can expect from our response team.

---

## 📌 Quick Summary (TL;DR)

| Question | Answer |
| :--- | :--- |
| **How does Sentinel stay safe?** | **Zero-Execution Architecture**: Files and inputs are analyzed purely as volatile in-memory byte streams. We never invoke shell interpreters, `eval()`, `exec()`, or subprocesses. |
| **Are uploaded files stored?** | **No**. Files reside only in temporary memory buffers (`io.BytesIO`) and are purged immediately after analysis. |
| **Found a vulnerability?** | **Report privately** to Lead Architect **[Kishan Sah](https://www.linkedin.com/in/kishan-sah-b97a73315/)**. Do NOT open public GitHub issues. |
| **Response Time?** | Initial acknowledgment within **24–48 hours**; triage and remediation status within **7 days**. |

---

## 🎯 Supported Versions

Security updates and critical patches are actively applied to the following release tracks:

| Version | Release Status | Supported | Security Maintenance |
| :---: | :---: | :---: | :---: |
| **v2.0.x (Current)** | `main` branch | ✅ Yes | Active real-time patches & zero-day response |
| **v1.x.x** | Legacy release | ⚠️ Critical Only | Backports for critical severity issues only |
| **< v1.0.0** | Experimental | ❌ No | Deprecated; please upgrade to `main` |

---

## 🚨 How to Report a Vulnerability

If you believe you have discovered a security vulnerability, parser bypass, or potential denial-of-service vector in SENTINEL CORE, please report it **responsibly and privately**.

> [!IMPORTANT]
> **Please DO NOT file public GitHub issues, pull requests, or forum posts for undisclosed security vulnerabilities.**
> Publicly disclosing an unpatched flaw puts active deployments and users at risk.

### ✉️ Private Reporting Channel
Please report findings directly to the Project Founder and Lead Architect:
* **Contact**: **Kishan Sah**
* **Direct Channel**: **[LinkedIn Direct Message](https://www.linkedin.com/in/kishan-sah-b97a73315/)**
* **Repository Private Advisory**: Via GitHub Security Advisories tab (when enabled).

### 📝 What to Include in Your Report
To help us triage and resolve the issue quickly, please provide:
1. **Summary**: A concise description of the vulnerability and attack vector.
2. **Affected Component**: The specific module involved (e.g., `app/malware_scanner.py`, `app/detector.py`, `/api/scan`).
3. **Step-by-Step Reproduction**: Clear steps to reproduce the issue.
4. **Proof of Concept (PoC)**: A safe sample file or text payload demonstrating the flaw (avoid live weaponized malware droppers; use synthetic test inputs).
5. **Impact Assessment**: What an attacker could achieve (e.g., parser crash, memory leak, evasion, false negative).
6. **Suggested Fix (Optional)**: If you have an idea or remediation patch, we welcome your input!

---

## ⏱️ Response Timelines & SLA

We follow coordinated vulnerability disclosure guidelines:

```
[ Step 1: Report Received ] ──▶ Acknowledged within 24-48 Hours
               │
               ▼
[ Step 2: Triaging & Validation ] ──▶ Reproducibility confirmed within 3-5 Days
               │
               ▼
[ Step 3: Patch Development ] ──▶ Fix tested & committed to private staging
               │
               ▼
[ Step 4: Coordinated Release ] ──▶ Public patch published & Reporter credited
```

* **Initial Acknowledgment**: Within **24 to 48 hours**.
* **Triage & Severity Score**: Within **3 to 5 business days**.
* **Remediation & Patch Deployment**: Critical issues are patched and pushed to `main` within **7 to 14 business days**.
* **Public Disclosure**: Only after a verified patch has been deployed and released.

---

## 🔍 In-Scope vs. Out-of-Scope

### ✅ In-Scope (Eligible for Investigation)
* **Parser Bypass**: Techniques that conceal high-risk malware magic bytes, disguised executables, or Trojan Source characters from detection.
* **Denial of Service (DoS)**: Algorithmic complexity attacks (e.g., catastrophic regex backtracking / ReDoS) that lock the CPU.
* **Zip Bomb Evasion**: Archives that defeat our 100:1 ratio or 60 MB uncompressed threshold.
* **Path Traversal**: Filename inputs that escape the sanitizer (`../../`).
* **Memory Corruption / Heap Exhaustion**: Payloads under 25 MB that cause unhandled server crashes or memory leaks.

### ❌ Out-of-Scope
* Volumetric network DDoS against hosting providers (Cloudflare, Vercel, Render).
* Social engineering or phishing targeting repository maintainers.
* Vulnerabilities requiring root/physical shell access to the host machine.
* Issues in third-party CDN libraries (e.g., Three.js CDN outage) unless caused by our configuration.
* Scanners flagging intentional test cases (such as the standard EICAR test string).

---

## 🏰 Built-in System Safety Guarantees

SENTINEL CORE is engineered under an uncompromising defense-in-depth model:

```
                  Untrusted Input (File / Text)
                                │
                                ▼
         ┌──────────────────────────────────────────────┐
         │          Boundary Inspection Barrier         │
         │  • Max Stream Cap: 25 MB                    │
         │  • Filename Path Traversal Sanitizer         │
         └──────────────────────┬───────────────────────┘
                                │
                                ▼
         ┌──────────────────────────────────────────────┐
         │        In-Memory Volatile Quarantine         │
         │  • 100% io.BytesIO stream processing         │
         │  • ZERO disk writes for untrusted files      │
         │  • NO eval(), exec(), or subprocess calls    │
         └──────────────────────┬───────────────────────┘
                                │
                                ▼
         ┌──────────────────────────────────────────────┐
         │       Decompression Bomb Neutralization      │
         │  • Expansion Cap: 60 MB                     │
         │  • Compression Ratio Check: 100:1 Threshold │
         │  • Nested Archive Recursion Blocker          │
         └──────────────────────┬───────────────────────┘
                                │
                                ▼
                  Sanitized Report Output (JSON)
```

1. **Zero Execution Policy**: Untrusted files are never executed, imported, or run. All inspection is static byte-level analysis.
2. **Volatile In-Memory Processing**: File bytes reside in volatile memory and are discarded after response completion.
3. **Decompression Bomb Shield**: Any archive whose uncompressed size exceeds $100\times$ its compressed size or 60 MB is aborted immediately.
4. **Data Privacy Guard**: The telemetry database never stores raw passwords, API tokens, or unmasked credit card numbers—only hashed and redacted metadata.

---

## 🏅 Security Researcher Hall of Fame

We believe in giving credit where credit is due. White-hat security researchers who responsibly report verified vulnerabilities will be:
* Permanently honored in our [`CONTRIBUTORS.md`](CONTRIBUTORS.md) Hall of Fame.
* Publicly credited in release patch notes (or kept anonymous if preferred).
* Provided with an official recommendation/reference on LinkedIn upon request.

---

<div align="center">
  <sub>Developed &amp; Maintained by <strong>Kishan Sah</strong> • Dedicated to Open Source Security &amp; Privacy</sub>
</div>
