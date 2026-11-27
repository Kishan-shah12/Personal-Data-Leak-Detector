# 🛡️ Project Overview & Goals // SENTINEL CORE

> **Mission**: To provide individuals, developers, and organizations with an uncompromising, client-agnostic cybersecurity gatekeeper that intercepts **unintentional data leaks** and **invisible covert malware** in real time—without ever running untrusted code or exposing user data to third-party clouds.

---

## ⚡ Quick Pitch

### 📌 1-Sentence Summary
**SENTINEL CORE** is an in-memory cybersecurity inspection matrix that detects sensitive data leaks (API keys, PII, payment cards) and covert malicious threats (zero-width steganography, Trojan Source, disguised executables, macro droppers) with a 100% Zero-Execution host safety guarantee.

### 📝 1-Paragraph Summary
Modern developers and teams frequently leak confidential cloud tokens and personal data into public repositories or internal chats. Simultaneously, threat actors hide malicious payloads inside invisible Unicode characters or disguised document extensions. **Sentinel Core** bridges the gap between traditional Data Loss Prevention (DLP) and Antivirus (AV) by providing an ultra-fast, local-first inspection engine wrapped in a futuristic 3D WebGL Holographic HUD. Untrusted files and text are processed strictly in volatile memory buffers, ensuring the host operating system is completely isolated from harm.

---

## 🎯 Primary Project Goals

SENTINEL CORE was engineered to accomplish five primary goals:

### 1. 🔑 Eliminate Unintentional Credential & Data Leaks
* Intercept AWS keys, OpenAI tokens, GitHub PATs, JWTs, and private keys before they are pushed to git or shared in teams.
* Validate financial numbers using the mathematical **Luhn algorithm (Mod 10 Checksum)** to eliminate false alarms.
* Use **Shannon Entropy Analysis** ($H > 3.8$ bits/char) to catch unknown or proprietary high-entropy secret tokens without relying solely on static regex patterns.

### 2. 👁️ Neutralize Covert Invisible Code & Steganography
* Expose and decode **Zero-Width Steganography** (`\u200B`, `\u200C`, `\u200D`, `\uFEFF`) hiding secret binary messages in seemingly benign plain text.
* Detect and block **Trojan Source attacks ([CVE-2021-42574](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-42574))**, where bidirectional Unicode characters deceive code reviewers into seeing comments while compilers execute malicious logic.

### 3. ☣️ Stop Disguised Binaries & Weaponized Documents
* Verify **True Magic Bytes** at byte offset 0 to expose `.exe`, `.elf`, or `.macho` binaries camouflaged with fake `.jpg` or `.pdf` extensions.
* Inspect Office documents (`.docx`, `.xlsm`) for hidden VBA macro droppers (`AutoOpen`, `Shell`, `vbaProject.bin`).
* Detect weaponized PDF structures (`/JavaScript`, `/OpenAction`) and script-based reverse shells / disk wipers.

### 4. 🔒 Guarantee 100% Zero-Execution Host Safety
* Never invoke `eval()`, `exec()`, `os.system()`, or shell subprocesses on untrusted inputs.
* Enforce strict resource boundaries: **25 MB upload limit**, **60 MB uncompressed archive limit**, and a **100:1 compression ratio check** to neutralize Zip Bombs.
* Eliminate path traversal vulnerabilities by stripping directory jump markers (`../../`).

### 5. 🌐 Democratize Security Telemetry with Immersive UX
* Provide an intuitive, real-time Cyberpunk interface built with **Three.js WebGL (3D Holographic Shield)** and the browser's native **Web Audio API**.
* Allow immediate **one-click sanitization and redaction** so users can safely share cleaned text.

---

## ⚠️ Why Sentinel Core? (The Problem It Solves)

| Traditional Problem | Why Existing Tools Fail | How Sentinel Core Solves It |
| :--- | :--- | :--- |
| **Privacy Risk** | Cloud scanners (e.g., VirusTotal) upload proprietary documents to external servers, violating NDA & privacy. | **Local-First & In-Memory**: Files are processed in volatile RAM buffers and never sent to external servers. |
| **Blind Spots** | Antivirus scanners ignore leaked API keys; DLP tools ignore zero-width steganography and disguised binaries. | **Dual-Engine Fusion**: Analyzes both sensitive data leaks AND weaponized malware payloads simultaneously. |
| **Server Crashes** | Malicious zip bombs or gigantic uploads cause Out-of-Memory (DoS) crashes on inspection gateways. | **Quota Enforcement**: Bounded 100:1 expansion quotas and 25 MB stream limits prevent memory exhaustion. |
| **False Alarms** | Regex-only tools flood users with fake credit card alerts for random 16-digit order numbers. | **Algorithmic Validation**: Luhn Mod 10 checksum verifies card validity before raising an alert. |

---

## 👥 Who Is Sentinel Core For?

* **👨‍💻 Developers & DevOps**: Pre-commit gate to inspect code, environment files, and configuration files before committing to Git.
* **🛡️ Security Analysts & SOC Teams**: Quick triage sandbox to inspect suspicious files without needing a heavy virtual machine.
* **🏢 Organizations & Remote Teams**: Pre-transmission filter to sanitize documents and chat attachments before external sharing.
* **🎓 Students & Researchers**: Reference architecture demonstrating Shannon entropy calculation, Luhn checksums, Unicode steganography decoding, and secure Python ASGI design.

---

## 📋 GitHub Repository Setup (Copy & Paste Ready)

For the repository owner, copy and paste these fields into GitHub's repository settings:

### 🏷️ Short Description (GitHub "About" Box - Max 350 chars)
```text
Dual-engine cybersecurity matrix for sensitive data leak detection (API keys, PII, Luhn-verified cards) and safe in-memory malware & invisible steganography quarantine (CVE-2021-42574, zero-width chars, disguised binaries) with an interactive 3D Three.js WebGL HUD.
```

### 🏷️ Suggested GitHub Topics / Tags
```text
cybersecurity, data-leak-prevention, malware-scanner, steganography-detector, trojan-source, shannon-entropy, luhn-algorithm, zero-execution, fast-api, threejs, python, infosec, dlp, security-tools, webgl
```

### 🔗 Website URL
```text
https://github.com/Kishan-shah12/Personal-Data-Leak-Detector
```

---

<div align="center">
  <sub>Architected with 🛡️ by <strong><a href="https://www.linkedin.com/in/kishan-sah-b97a73315/">Kishan Sah</a></strong> • Zero-Execution Host Isolation Guaranteed</sub>
</div>
