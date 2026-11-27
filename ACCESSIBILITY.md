# ♿ Accessibility Statement // SENTINEL CORE

> **Our Pledge**: Cyber defense tools should be accessible to everyone. **SENTINEL CORE** is designed and built to ensure that security analysts, developers, and everyday users—regardless of ability, neurodivergence, or assistive technology—can comfortably inspect data leaks and malware threats.

This project is founded and architected by **[Kishan Sah](https://www.linkedin.com/in/kishan-sah-b97a73315/)** with a commitment to **inclusive design** and compliance with **WCAG 2.1 Level AA** and **Section 508** accessibility standards.

---

## 📌 Quick Summary of Accessibility Features

| Feature | Implementation | Benefit |
| :--- | :--- | :--- |
| **Keyboard Navigation** | Full `Tab` key traversal with focus outlines | Allows full operation without a mouse |
| **Skip Navigation** | Direct `<a href="#main-content" class="skip-link">` | Instantly bypasses headers directly to the workbench |
| **Screen Reader Landmarks** | Semantic `<header>`, `<main>`, `<footer>` landmarks | Eliminates confusion and passes Deque `axe-core` audits |
| **Dual-Mode Threat Signaling** | Text tags (`NOMINAL`, `CRITICAL`), icons, and colors | Accessible for color-blind users (deuteranopia, protanopia) |
| **Procedural Audio Cues** | Native Web Audio synthesizer with mute toggle | Ambient acoustic telemetry for low-vision users |
| **Touch Target Ergonomics** | Minimum $44 \times 44\text{px}$ touch targets & safe-area insets | Comfortable for mobile, tablet, and motor-impaired users |

---

## 🎯 Conformance & Standards

SENTINEL CORE targets conformance with the following international digital accessibility guidelines:
* **[W3C Web Content Accessibility Guidelines (WCAG) 2.1](https://www.w3.org/WAI/standards-guidelines/wcag/)**: Level A & Level AA.
* **[WAI-ARIA 1.2](https://www.w3.org/WAI/standards-guidelines/aria/)**: Semantic landmark regions and descriptive labels.
* **[Section 508](https://www.section508.gov/) of the U.S. Rehabilitation Act**: Technical standards for federal IT accessibility.

---

## ⌨️ 1. Keyboard Navigation & Assistive Control

Every interactive element—including text areas, file drop zones, preset buttons, audio controls, and the sanitization clipboard action—is fully keyboard-operable:

* **Skip to Main Content**:
  - Pressing `Tab` upon landing reveals an accessible skip-link: `"Skip to main content"`.
  - Pressing `Enter` jumps the focus directly past the navigation bar into the interactive workbench.
* **Predictable Focus Order**:
  - Focus order follows the logical visual reading hierarchy from top to bottom.
  - Interactive buttons and inputs feature high-visibility neon cyan/white focus rings (`outline: 2px solid #ffffff`).
* **Shortcuts & Triggers**:
  - `Tab` / `Shift + Tab`: Navigate forward and backward between controls.
  - `Enter` / `Space`: Activate preset buttons, audio toggles, and analysis scans.

---

## 👁️ 2. Visual Accessibility & Color Independence

We follow the principle that **color must never be the sole conveyor of critical security information**:

### 🎨 Color Contrast Compliance
* Body text (`#f8fafc`) against the dark void background (`#030712`) achieves a contrast ratio of **18.4:1**, significantly exceeding the WCAG AA minimum requirement of 4.5:1.
* Secondary telemetry labels (`#94a3b8`) maintain a contrast ratio exceeding **7.2:1**.

### 🚥 Tri-Layer Threat Signaling (For Color-Blind Users)
When the scanner identifies a threat or leak, it communicates severity across three independent channels:
1. **Explicit Text State**: e.g., `STATUS: NOMINAL` vs `STATUS: HIGH RISK` vs `STATUS: CRITICAL THREAT`.
2. **Distinct Unicode Icons**: e.g., 🛡️ (Safe) • ⚡ (Leak) • 👁️ (Steganography) • ☣️ (Malware).
3. **Quantitative Metric**: Numerical Risk Score from `0 / 100` to `100 / 100`.

---

## 🔊 3. Auditory Telemetry (Web Audio API)

To assist low-vision users and provide ambient operational awareness:
* **Procedural Acoustic Feedback**: Built using the browser's native `AudioContext` without third-party audio files:
  - **Clean Scan**: Low, reassuring single-tone sine wave pulse ($440\text{ Hz}$).
  - **Data Leak**: Ascending two-tone alert chime ($587\text{ Hz} \rightarrow 880\text{ Hz}$).
  - **Malware Detected**: Multi-frequency warning klaxon.
* **User Audio Autonomy**:
  - A prominent header button allows one-click toggling (`🔊 AUDIO: ON` $\leftrightarrow$ `🔇 AUDIO: OFF`).
  - Audio starts muted or gracefully waits for user interaction, complying with browser autoplay policies.

---

## 📱 4. Assistive Technology & Screen Readers

The frontend was audited to ensure seamless interoperability with screen readers including **NVDA**, **JAWS**, **Apple VoiceOver**, and **ChromeVox**:

* **Landmark Regions**:
  - `<header class="navbar" role="banner">`
  - `<main id="main-content" class="main-landmark" role="main">`
  - `<footer class="app-footer" role="contentinfo">`
* **Decorative Asset Isolation**:
  - Ambient cyber grids, scanlines, and cosmetic SVG reticles are marked with `aria-hidden="true"` so screen readers ignore visual clutter.
* **Descriptive Section Labels**:
  - `<section class="hud-metrics" aria-label="Security Telemetry Metrics">`
  - `<section class="workbench-grid" aria-label="Security Workbench and Threat Scanner">`
* **Form Accessibility**:
  - The direct input area features clear placeholder text and descriptive screen-reader context.

---

## 🧪 5. Accessibility Testing Methodology

Accessibility is continuously validated through automated and manual tests:
1. **Automated Axe Audits**: Tested against Deque `axe-core` 4.14 rule sets ensuring zero critical violations (`landmark-one-main`, `document-title`, `meta-description`).
2. **Keyboard Traversal Audits**: Manual end-to-end verification without a mouse.
3. **Screen Reader Verification**: Tested using Apple VoiceOver on macOS and NVDA on Windows.
4. **Contrast Grids**: Validated using WebAIM Color Contrast Checker.

---

## 📬 6. Feedback & Accessibility Barrier Reporting

If you encounter any barrier, unreadable element, or navigation friction while using SENTINEL CORE, please let us know so we can resolve it promptly:

* **Maintainer**: **Kishan Sah**
* **Direct Channel**: **[LinkedIn Direct Message](https://www.linkedin.com/in/kishan-sah-b97a73315/)**
* **GitHub Issues**: Open an issue using our [Bug Report Template](.github/ISSUE_TEMPLATE/bug_report.md) with the label `accessibility`.

Please include the assistive technology used (e.g., VoiceOver, NVDA, screen magnifier), your browser, and the specific barrier encountered. We are committed to responding within 48 hours.

---

<div align="center">
  <sub>Architected with 🛡️ &amp; ♿ by <strong>Kishan Sah</strong> • Dedicated to an inclusive security ecosystem for everyone.</sub>
</div>
