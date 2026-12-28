# VERDICT — Vulnerability Prioritization, Attack-Path & Act 854 Simulator

An interactive, 100% client-side security risk simulator built for a fictional Malaysian digital bank (**Amanah Digital Bank MY**). Zero backend, zero paid API keys, offline-first, and ready to host free on **GitHub Pages**.

## What It Demonstrates
- **Risk-Based Prioritization vs. Raw CVSS:** Toggle between **True Risk Order** and **Naive CVSS Order** to see why an isolated CVSS 9.8 print spooler bug drops below internet-facing SQLi, BOLA, and Agentic AI flaws.
- **False Positive Verification:** Inspect realistic RPM/changelog proof logs on a scanner-flagged CVSS 9.1 OpenSSL alert and mark it **False Positive**.
- **Live Playable Bank Architecture Map:** Press **Simulate attack** to trace exploit hops across Public, DMZ, Application/AI, and Restricted NCII Core zones—then flip **4 Defense Switches** (*WAF, Segmentation, Emergency Patching, AI Least-Privilege Gate*) to block paths and recalculate residual risk live.
- **Agentic AI Security (OWASP GenAI/Agentic Top 10:2026):** Models indirect PDF prompt injection and excessive AI tool permissions alongside classic OWASP Top 10:2025 Web & Infrastructure risks.
- **Malaysia Cyber Security Act 2024 (Act 854) NCII Compliance:** Dynamically evaluates Immediate / 6-hour initial / 14-day full NCII reporting triggers and exports a ready-to-share **Executive Client Brief (`.md`)**.

## Codebase Structure (6 Core Files)
```text
VERDICT/
├── index.html          # Semantic 3-zone workspace + SVG bank topology + export modal
├── styles.css          # Editorial light-theme design system (IBM Plex Sans & Mono)
├── data/findings.js    # 8 synthetic findings, bank topology, and 4 defense switches
├── js/riskEngine.js    # Transparent risk math & Malaysia Act 854 compliance engine
├── js/app.js           # Interactive UI controller, attack playback, and brief exporter
└── INTERVIEW_GUIDE.md  # 2–3 minute technical interview demo script
```

## Run Locally or Host Free on GitHub Pages
- **Local:** Run any static server from the repo root (e.g. `python3 -m http.server 4173`) and open `http://localhost:4173`.
- **GitHub Pages (RM0 forever):** In GitHub repo **Settings -> Pages**, set Source to **Deploy from a branch** (`main` / `/ (root)`).

> All bank names, accounts, CVEs, logs, and telemetry in this repository are **100% synthetic** for educational and portfolio demonstration purposes.
