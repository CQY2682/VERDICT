# VERDICT — 2–3 Minute Interview Walkthrough Guide

Tailored for fresh-graduate cybersecurity interviews in Malaysia (LGMS, Ensign, Wizlynx, Big 4, and Malaysian banks) across **Vulnerability Management / Junior Technical Security Consultant**, **GRC / Technology Risk**, and **Agentic AI Security** tracks.

---

## 1. 30-Second Pitch
> "During my internship at Condition Zebra, I saw how raw scanner output (sorted only by CVSS) creates noise—critical scores on isolated systems sit above real internet-facing risks, and banner-matching scanners raise false positives. I built **VERDICT**, a 100% client-side interactive risk simulator for a fictional Malaysian digital bank (**Amanah Digital Bank MY**) that shows risk-based prioritization, live attack-path blocking, Agentic AI tool-abuse controls, and **Malaysia Cyber Security Act 2024 (Act 854)** NCII reporting triggers."

---

## 2. Live 2-Minute Demo Flow (4 Clicks That Impress Interviewers)

1. **Click `Naive CVSS order` -> then back to `True risk order`**
   - Point out **F-06 (CVSS 9.8 Print Spooler RCE)**: *"A naive scanner puts this #1, wasting emergency downtime. Once you add exposure (`isolated` = 0.45×) and asset criticality (`low_support` = 0.65×), it drops to the bottom—so the bank fixes internet-facing SQLi (**F-01**) and BOLA (**F-02**) on the Core Banking Ledger first."*
2. **Click `F-07` (CVSS 9.1 OpenSSL) -> show the Proof Log -> click `Mark false positive`**
   - Explain: *"Before escalating to a client, an analyst verifies whether the distro backported the patch (`rpm -q --changelog`). Marking it False Positive drops its risk to `0` and removes noise from the client brief."*
3. **Click `F-03` (Indirect Prompt Injection in Loan PDF) -> press `Simulate attack` -> toggle `AI least-privilege gate` ON**
   - Explain: *"Modern banks are deploying LLM copilots. Here, hidden white text inside a customer PDF hijacks the agent into calling a privileged fee-waiver tool (OWASP GenAI/Agentic Top 10:2026). Flipping the AI Least-Privilege Gate blocks the hop at the copilot and prevents an Act 854 NCII incident."*
4. **Click `Export client brief`**
   - Show the live executive Markdown summary with residual risk, active controls, and **Act 854 NCII reporting windows (`Immediate / 6-hour initial / 14-day full`)** for Banking & Finance NCII systems.

---

## 3. How `js/riskEngine.js` Works (Know This Cold)

The entire risk brain lives in one readable file ([`js/riskEngine.js`](js/riskEngine.js)):

```text
Base Score        = CVSS × 4.5                  (maps 0–10 CVSS onto a 0–45 base)
Raw Context Risk  = min(100, Base × Exposure × AssetCriticality × Exploitability)
Residual Risk     = Raw Context Risk − Control Mitigation   (or 0 if False Positive)
```

- **Exposure multipliers:** `internet` (`1.35`), `internal_dmz` (`1.05`), `isolated` (`0.45`)
- **Asset criticality:** `ncii_core` (`1.30`), `standard_app` (`1.00`), `low_support` (`0.65`)
- **Exploitability:** `active_poc` (`1.25`), `functional` (`1.05`), `theoretical_only` (`0.80`), `unverified_banner` (`0.70`)
- **Control mitigation:** Full blocking control reduces contextual risk by `88%` (leaving residual risk rather than claiming "0% risk", which mirrors real security posture!); partial control reduces by `30%`.

---

## 4. Likely Follow-Up Questions & Crisp Answers

- **Q: Why doesn't a full control reduce risk to 0?**
  - *A: Defense controls reduce likelihood/impact significantly (88% here), but residual risk still exists until root-cause code/architecture fixes are verified—unlike a confirmed False Positive, which genuinely has 0 vulnerability risk.*
- **Q: Why does WAF only give partial mitigation for F-02 (BOLA/IDOR)?**
  - *A: A WAF sees a valid JWT and a valid numeric ID—it can rate-limit scraping, but it cannot know which customer owns account `10440982`. Only server-side object-level authorization (`Emergency patching`) fully fixes BOLA.*
- **Q: How does Malaysia's Cyber Security Act 2024 (Act 854) apply here?**
  - *A: Banking & Finance is a designated NCII sector under Act 854. Material incidents impacting NCII banking services carry strict NACSA / sector-lead notification timelines (Immediate notification, initial details within 6 hours, and full incident report within 14 days). Non-NCII assets like an isolated printer or static marketing microsite do not trigger Act 854.*
- **Q: How would you extend this next?**
  - *A: Phase 2 adds a client-side Qualys VMDR / Nessus CSV importer to score real scan exports in-browser; Phase 3 adds an interactive Act 854 6-hour filing drill.*
