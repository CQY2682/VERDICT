(function () {
  "use strict";

/**
 * VERDICT — Transparent Risk & Malaysia Act 854 Prioritization Engine
 *
 * Transparent, concise scoring logic (~120 lines) covering exposure, NCII asset
 * criticality, exploitability, control mitigation, and Act 854 triggers.
 */

const EXPOSURE_MULTIPLIER = {
  internet: 1.35,      // Directly reachable from the public internet
  internal_dmz: 1.05,  // Reachable from internal/DMZ pivot
  isolated: 0.45       // Air-gapped / isolated VLAN (e.g. legacy print spooler)
};

const ASSET_MULTIPLIER = {
  ncii_core: 1.30,     // Core banking ledger, payments, or privileged AI tools
  standard_app: 1.00,  // Standard internal business app
  low_support: 0.65    // Brochure microsite or non-critical back-office printer
};

const EXPLOITABILITY_MULTIPLIER = {
  active_poc: 1.25,        // Verified PoC or active exploitation pattern
  functional: 1.05,        // Reliable chained/internal abuse
  theoretical_only: 0.80,  // Hardening or isolated service
  unverified_banner: 0.70  // Scanner banner match pending analyst verification
};

/**
 * Evaluate a single finding given active Defense Switches and analyst triage state.
 */
function evaluateFinding(finding, activeSwitches, triageMap) {
  const isFalsePositive = triageMap[finding.id] === "false_positive";

  // Check which active defense switches mitigate this finding
  const appliedMitigations = finding.mitigatedBy.filter(
    (m) => Boolean(activeSwitches[m.switchId])
  );
  const fullBlock = appliedMitigations.find((m) => m.strength === "full") || null;
  const hasPartial = appliedMitigations.some((m) => m.strength === "partial");

  // Step 1: Base score from CVSS (0–45 scale before context multipliers)
  const baseScore = finding.cvss * 4.5;
  const expMult = EXPOSURE_MULTIPLIER[finding.exposure] ?? 1.0;
  const assetMult = ASSET_MULTIPLIER[finding.assetCriticality] ?? 1.0;
  const exploitMult = EXPLOITABILITY_MULTIPLIER[finding.exploitability] ?? 1.0;

  // Step 2: Contextual raw risk (capped at 100)
  const rawContextRisk = Math.min(100, Math.round(baseScore * expMult * assetMult * exploitMult));

  // Step 3: Apply analyst verdict and live Defense Switches
  let mitigationReduction = 0;
  let status = "open";
  if (isFalsePositive) {
    status = "false_positive";
    mitigationReduction = rawContextRisk;
  } else if (fullBlock) {
    status = "blocked";
    mitigationReduction = Math.round(rawContextRisk * 0.88);
  } else if (hasPartial) {
    status = "reduced";
    mitigationReduction = Math.round(rawContextRisk * 0.30);
  }

  const trueRisk = isFalsePositive ? 0 : Math.max(0, rawContextRisk - mitigationReduction);

  // Step 4: Determine Malaysia Cyber Security Act 2024 (Act 854) NCII reporting window
  const act854 = evaluateAct854(finding, status);

  return {
    ...finding,
    status,
    isFalsePositive,
    baseScore: Number(baseScore.toFixed(1)),
    expMult,
    assetMult,
    exploitMult,
    rawContextRisk,
    mitigationReduction,
    trueRisk,
    severityLabel: riskToSeverity(trueRisk, status),
    blockedAtNode: fullBlock ? fullBlock.blockAtNode : null,
    appliedMitigations,
    act854
  };
}

/**
 * Malaysia Cyber Security Act 2024 (Act 854) — Banking & Finance NCII Reporting Rules:
 * - Immediate notification + 6-hour initial details + 14-day full incident report
 *   for active/material NCII cyber incidents.
 */
function evaluateAct854(finding, status) {
  if (status === "false_positive") {
    return {
      triggered: false,
      tier: "None",
      timeline: "No filing (verified false positive)",
      detail: "Scanner alert disproved with package/probe evidence. Retain verification record for audit trail."
    };
  }
  if (finding.nciiImpact === "none") {
    return {
      triggered: false,
      tier: "None",
      timeline: "Not NCII-reportable",
      detail: "Asset sits outside Banking & Finance NCII core services; handle via standard remediation SLA."
    };
  }
  if (status === "blocked") {
    return {
      triggered: false,
      tier: "Prevented",
      timeline: "Prevented (no reportable breach)",
      detail: "Active defense control blocks the attack path before NCII banking systems are impacted."
    };
  }
  if (finding.nciiImpact === "immediate") {
    return {
      triggered: true,
      tier: "Immediate / 6h",
      timeline: "Immediate -> 6h initial -> 14d full",
      detail: "Material threat to Banking NCII core. If exploited: notify NACSA/BNM immediately, file initial details within 6 hours, full report within 14 days."
    };
  }
  return {
    triggered: true,
    tier: "6h / 14d",
    timeline: "6h initial -> 14d full report",
    detail: "Impacts Banking NCII customer data/controls. If exploited: submit initial particulars within 6 hours and full root-cause report within 14 days under Act 854."
  };
}

function riskToSeverity(score, status) {
  if (status === "false_positive") return "False positive";
  if (status === "blocked") return "Mitigated";
  if (score >= 80) return "Critical";
  if (score >= 60) return "High";
  if (score >= 35) return "Medium";
  return "Low";
}

/**
 * Rank all findings in BOTH Naive CVSS Order and True Risk Order,
 * computing each finding's rank shift so the UI can show why raw CVSS misleads.
 */
function rankFindings(findings, activeSwitches, triageMap, sortMode = "true_risk") {
  const evaluated = findings.map((f) => evaluateFinding(f, activeSwitches, triageMap));

  const naiveSorted = [...evaluated].sort((a, b) => b.cvss - a.cvss || a.id.localeCompare(b.id));
  const trueSorted = [...evaluated].sort((a, b) => b.trueRisk - a.trueRisk || b.cvss - a.cvss);

  const naiveRankMap = new Map(naiveSorted.map((f, i) => [f.id, i + 1]));
  const trueRankMap = new Map(trueSorted.map((f, i) => [f.id, i + 1]));

  const withRanks = evaluated.map((f) => {
    const naiveRank = naiveRankMap.get(f.id);
    const trueRank = trueRankMap.get(f.id);
    return {
      ...f,
      naiveRank,
      trueRank,
      rankDelta: naiveRank - trueRank // positive = moved UP in true risk; negative = dropped DOWN
    };
  });

  return withRanks.sort((a, b) =>
    sortMode === "naive_cvss" ? a.naiveRank - b.naiveRank : a.trueRank - b.trueRank
  );
}

/**
 * Aggregate bank-wide posture metrics for the top telemetry strip.
 */
function computeBankPosture(rankedFindings) {
  const active = rankedFindings.filter((f) => !f.isFalsePositive);
  const openCount = active.filter((f) => f.status === "open" || f.status === "reduced").length;
  const blockedCount = active.filter((f) => f.status === "blocked").length;
  const falsePositives = rankedFindings.filter((f) => f.isFalsePositive).length;
  const act854Triggers = rankedFindings.filter((f) => f.act854.triggered).length;

  const avgRisk = active.length
    ? Math.round(active.reduce((sum, f) => sum + f.trueRisk, 0) / active.length)
    : 0;

  return { avgRisk, openCount, blockedCount, falsePositives, act854Triggers };
}

  window.VERDICT = Object.assign(window.VERDICT || {}, {
    evaluateFinding,
    rankFindings,
    computeBankPosture
  });
})();
