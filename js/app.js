/**
 * VERDICT — Interactive UI Controller
 * Manages finding selection, Naive CVSS vs. True Risk ranking,
 * animated SVG attack-path playback, Defense Switches, False Positive triage,
 * and 1-click Executive Client Brief export.
 */

import {
  BANK_PROFILE,
  DEFENSE_SWITCHES,
  FINDINGS,
  TOPOLOGY_EDGES,
  TOPOLOGY_NODES
} from "../data/findings.js";
import { computeBankPosture, rankFindings } from "./riskEngine.js";

const SVG_NS = "http://www.w3.org/2000/svg";

// Application state
const state = {
  selectedId: FINDINGS[0].id,
  sortMode: "true_risk", // "true_risk" | "naive_cvss"
  domainFilter: "All",
  activeSwitches: {
    waf: false,
    segmentation: false,
    patching: false,
    ai_gate: false
  },
  triageMap: {}, // { [findingId]: "true_positive" | "false_positive" }
  simTimerIds: [],
  simState: "ready", // "ready" | "running" | "breached" | "blocked" | "fp"
  simStepIndex: -1
};

// DOM references
const el = {
  kpiRisk: document.getElementById("kpi-risk"),
  kpiOpen: document.getElementById("kpi-open"),
  kpiAct854: document.getElementById("kpi-act854"),
  kpiFp: document.getElementById("kpi-fp"),
  queueCount: document.getElementById("queue-count"),
  sortTrueRisk: document.getElementById("sort-true-risk"),
  sortNaiveCvss: document.getElementById("sort-naive-cvss"),
  sortCallout: document.getElementById("sort-callout"),
  findingList: document.getElementById("finding-list"),
  mapTitle: document.getElementById("map-finding-title"),
  mapAsset: document.getElementById("map-finding-asset"),
  simBadge: document.getElementById("sim-state-badge"),
  btnSimulate: document.getElementById("btn-simulate"),
  btnReset: document.getElementById("btn-reset"),
  btnExport: document.getElementById("btn-export"),
  mapEdges: document.getElementById("map-edges"),
  mapActivePath: document.getElementById("map-active-path"),
  mapNodes: document.getElementById("map-nodes"),
  mapPacketLayer: document.getElementById("map-packet-layer"),
  traceOutcome: document.getElementById("trace-outcome"),
  traceSteps: document.getElementById("trace-steps"),
  switchesGrid: document.getElementById("defense-switches"),
  detailId: document.getElementById("detail-id"),
  detailStatus: document.getElementById("detail-status"),
  detailSummary: document.getElementById("detail-summary"),
  btnMarkTp: document.getElementById("btn-mark-tp"),
  btnMarkFp: document.getElementById("btn-mark-fp"),
  detailHook: document.getElementById("detail-interview-hook"),
  detailRiskTotal: document.getElementById("detail-risk-total"),
  detailMathGrid: document.getElementById("detail-math-grid"),
  detailFormulaLine: document.getElementById("detail-formula-line"),
  detailActBadge: document.getElementById("detail-act-badge"),
  detailActCard: document.getElementById("detail-act-card"),
  detailActTimeline: document.getElementById("detail-act-timeline"),
  detailActDetail: document.getElementById("detail-act-detail"),
  detailOwasp: document.getElementById("detail-owasp"),
  detailMitre: document.getElementById("detail-mitre"),
  detailCvssVector: document.getElementById("detail-cvss-vector"),
  detailEvidence: document.getElementById("detail-evidence"),
  detailRemediation: document.getElementById("detail-remediation"),
  exportModal: document.getElementById("export-modal"),
  briefPreview: document.getElementById("brief-preview"),
  btnCloseModal: document.getElementById("btn-close-modal"),
  btnCopyBrief: document.getElementById("btn-copy-brief"),
  btnDownloadBrief: document.getElementById("btn-download-brief"),
  copyFeedback: document.getElementById("copy-feedback")
};

// Map coordinates scaled cleanly into the 760x368 viewBox
const NODE_POS = {
  internet: { x: 76, y: 184 },
  gateway: { x: 235, y: 112 },
  portal: { x: 235, y: 258 },
  payments: { x: 428, y: 88 },
  copilot: { x: 428, y: 184 },
  jump: { x: 428, y: 282 },
  ledger: { x: 646, y: 104 },
  tools: { x: 646, y: 192 },
  print: { x: 646, y: 316 }
};

function clearSimTimers() {
  state.simTimerIds.forEach((id) => clearTimeout(id));
  state.simTimerIds = [];
}

function getRanked() {
  return rankFindings(FINDINGS, state.activeSwitches, state.triageMap, state.sortMode);
}

function getSelected(ranked) {
  return ranked.find((f) => f.id === state.selectedId) || ranked[0];
}

function renderAll() {
  const ranked = getRanked();
  const selected = getSelected(ranked);
  state.selectedId = selected.id;

  renderPosture(ranked);
  renderQueue(ranked, selected);
  renderMap(selected);
  renderTrace(selected);
  renderSwitches(selected);
  renderDrawer(selected);
}

function renderPosture(ranked) {
  const posture = computeBankPosture(ranked);
  el.kpiRisk.textContent = `${posture.avgRisk} / 100`;
  el.kpiRisk.className = `kpi-value ${posture.avgRisk >= 60 ? "is-danger" : posture.avgRisk <= 25 ? "is-ok" : ""}`;
  el.kpiOpen.textContent = `${posture.openCount} / ${ranked.length - posture.falsePositives}`;
  el.kpiAct854.textContent = String(posture.act854Triggers);
  el.kpiAct854.className = `kpi-value ${posture.act854Triggers > 0 ? "is-danger" : "is-ok"}`;
  el.kpiFp.textContent = String(posture.falsePositives);
}

function renderQueue(ranked, selected) {
  const filtered = state.domainFilter === "All"
    ? ranked
    : ranked.filter((f) => f.domain === state.domainFilter);

  el.queueCount.textContent = `${filtered.length} ${filtered.length === 1 ? "finding" : "findings"}`;
  el.sortTrueRisk.classList.toggle("is-active", state.sortMode === "true_risk");
  el.sortTrueRisk.setAttribute("aria-selected", String(state.sortMode === "true_risk"));
  el.sortNaiveCvss.classList.toggle("is-active", state.sortMode === "naive_cvss");
  el.sortNaiveCvss.setAttribute("aria-selected", String(state.sortMode === "naive_cvss"));

  el.sortCallout.textContent = state.sortMode === "true_risk"
    ? "True risk order: exposure, NCII asset criticality, exploitability, and active controls."
    : "Naive CVSS order: raw scanner scores put an isolated print bug and a false positive on top.";

  el.findingList.replaceChildren();

  filtered.forEach((f) => {
    const li = document.createElement("li");
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `finding-card${f.id === selected.id ? " is-selected" : ""}${f.isFalsePositive ? " is-fp" : ""}`;
    btn.setAttribute("role", "option");
    btn.setAttribute("aria-selected", String(f.id === selected.id));

    const rankNumber = state.sortMode === "naive_cvss" ? f.naiveRank : f.trueRank;
    const sevClass = f.isFalsePositive
      ? "sev-fp"
      : f.status === "blocked"
        ? "sev-mitigated"
        : f.trueRisk >= 80
          ? "sev-critical"
          : f.trueRisk >= 60
            ? "sev-high"
            : f.trueRisk >= 35
              ? "sev-medium"
              : "sev-low";

    const domainClass = f.domain === "Web" ? "domain-web" : f.domain === "Infra" ? "domain-infra" : "domain-ai";
    const actClass = f.act854.triggered ? "is-triggered" : f.act854.tier === "Prevented" ? "is-prevented" : "is-none";

    // Build top row safely
    const topRow = document.createElement("div");
    topRow.className = "finding-card-top";

    const rankGroup = document.createElement("span");
    rankGroup.className = "finding-rank-group";

    const rankSpan = document.createElement("span");
    rankSpan.className = "rank-num";
    rankSpan.textContent = `#${rankNumber} · ${f.id}`;
    rankGroup.appendChild(rankSpan);

    if (state.sortMode === "true_risk" && f.rankDelta !== 0) {
      const shift = document.createElement("span");
      shift.className = `rank-shift ${f.rankDelta > 0 ? "is-up" : "is-down"}`;
      shift.textContent = f.rankDelta > 0 ? `+${f.rankDelta}` : `${f.rankDelta}`;
      shift.title = `Rank change compared to Naive CVSS (#${f.naiveRank})`;
      rankGroup.appendChild(shift);
    }

    const scores = document.createElement("span");
    scores.className = "score-pair";
    const cvssChip = document.createElement("span");
    cvssChip.className = "cvss-chip";
    cvssChip.textContent = `CVSS ${f.cvss.toFixed(1)}`;
    const riskChip = document.createElement("span");
    riskChip.className = `risk-chip ${sevClass}`;
    riskChip.textContent = f.isFalsePositive ? "FP" : `Risk ${f.trueRisk}`;
    scores.append(cvssChip, riskChip);

    topRow.append(rankGroup, scores);

    const titleEl = document.createElement("p");
    titleEl.className = "finding-card-title";
    titleEl.textContent = f.title;

    const metaRow = document.createElement("div");
    metaRow.className = "finding-card-meta";

    const domLabel = document.createElement("span");
    domLabel.className = "domain-label";
    const dot = document.createElement("span");
    dot.className = `domain-dot ${domainClass}`;
    domLabel.append(dot, document.createTextNode(f.domain));

    const actPill = document.createElement("span");
    actPill.className = `act-pill-sm ${actClass}`;
    actPill.textContent = f.act854.triggered
      ? `Act 854: ${f.act854.tier}`
      : f.act854.tier === "Prevented"
        ? "Blocked"
        : "No Act 854";

    metaRow.append(domLabel, actPill);

    btn.append(topRow, titleEl, metaRow);
    btn.addEventListener("click", () => {
      clearSimTimers();
      state.selectedId = f.id;
      state.simState = "ready";
      state.simStepIndex = -1;
      renderAll();
    });

    li.appendChild(btn);
    el.findingList.appendChild(li);
  });
}

function createSvg(tag, attrs = {}) {
  const node = document.createElementNS(SVG_NS, tag);
  Object.entries(attrs).forEach(([k, v]) => node.setAttribute(k, String(v)));
  return node;
}

function renderMap(selected) {
  el.mapTitle.textContent = `${selected.id} · ${selected.title}`;
  el.mapAsset.textContent = selected.asset;

  // Update simulation status pill
  el.simBadge.className = "sim-state-pill";
  if (state.simState === "running") {
    el.simBadge.textContent = "Tracing path";
    el.simBadge.classList.add("is-running");
  } else if (selected.isFalsePositive) {
    el.simBadge.textContent = "False positive";
  } else if (selected.status === "blocked") {
    el.simBadge.textContent = "Blocked by control";
    el.simBadge.classList.add("is-blocked");
  } else if (state.simState === "breached") {
    el.simBadge.textContent = "Attack reached target";
    el.simBadge.classList.add("is-breach");
  } else {
    el.simBadge.textContent = "Exposed";
    el.simBadge.classList.add("is-breach");
  }

  // Determine how far the attack reaches
  const path = selected.attackPath;
  const blockIndex = selected.blockedAtNode ? path.indexOf(selected.blockedAtNode) : -1;
  const effectiveEndIndex = selected.isFalsePositive
    ? 1
    : blockIndex >= 0
      ? blockIndex
      : path.length - 1;

  // Render static topology edges once
  if (!el.mapEdges.hasChildNodes()) {
    TOPOLOGY_EDGES.forEach((edge) => {
      const a = NODE_POS[edge.from];
      const b = NODE_POS[edge.to];
      el.mapEdges.appendChild(
        createSvg("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y, class: "edge-base" })
      );
    });
  }

  // Render active attack path edges
  el.mapActivePath.replaceChildren();
  const visibleLimit = state.simStepIndex >= 0 ? Math.min(state.simStepIndex, effectiveEndIndex) : effectiveEndIndex;
  for (let i = 0; i < visibleLimit; i += 1) {
    const a = NODE_POS[path[i]];
    const b = NODE_POS[path[i + 1]];
    const edgeClass = selected.isFalsePositive
      ? "edge-highlight is-fp"
      : selected.status === "blocked"
        ? "edge-highlight is-blocked"
        : "edge-highlight";
    el.mapActivePath.appendChild(
      createSvg("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y, class: edgeClass })
    );
  }

  // Render nodes
  el.mapNodes.replaceChildren();
  TOPOLOGY_NODES.forEach((n) => {
    const pos = NODE_POS[n.id];
    const pathIdx = path.indexOf(n.id);
    const isOnPath = pathIdx >= 0;
    const isReached = isOnPath && pathIdx <= visibleLimit;
    const isBlockNode = selected.blockedAtNode === n.id;

    let stateClass = "";
    if (selected.isFalsePositive && isOnPath) {
      stateClass = "is-fp-node";
    } else if (isBlockNode) {
      stateClass = "is-shielded";
    } else if (isReached && selected.status !== "blocked") {
      stateClass = "is-hit";
    } else if (isOnPath) {
      stateClass = "is-on-path";
    }

    const g = createSvg("g", { class: `topo-node ${stateClass}` });
    const width = n.zone === "external" ? 104 : n.zone === "dmz" ? 132 : n.zone === "app" ? 156 : 172;
    const height = 52;
    const rx = pos.x - width / 2;
    const ry = pos.y - height / 2;

    g.appendChild(createSvg("rect", { x: rx, y: ry, width, height, rx: 7, class: "node-rect" }));

    const title = createSvg("text", { x: rx + 10, y: ry + 21, class: "node-title" });
    title.textContent = n.label;
    g.appendChild(title);

    const sub = createSvg("text", { x: rx + 10, y: ry + 37, class: "node-sub" });
    sub.textContent = isBlockNode ? "Blocked by active control" : n.sub;
    g.appendChild(sub);

    if (n.isNcii) {
      g.appendChild(createSvg("rect", { x: rx + width - 40, y: ry + 8, width: 32, height: 14, rx: 3, class: "ncii-chip-bg" }));
      const badge = createSvg("text", { x: rx + width - 35, y: ry + 18, class: "ncii-chip-text" });
      badge.textContent = "NCII";
      g.appendChild(badge);
    }

    el.mapNodes.appendChild(g);
  });

  // Render packet indicator at current simulated hop
  el.mapPacketLayer.replaceChildren();
  if (state.simStepIndex >= 0 && state.simStepIndex <= effectiveEndIndex) {
    const hopPos = NODE_POS[path[state.simStepIndex]];
    el.mapPacketLayer.appendChild(
      createSvg("circle", {
        cx: hopPos.x,
        cy: hopPos.y - 26,
        r: 5.5,
        class: `packet-dot${selected.status === "blocked" ? " is-blocked" : ""}`
      })
    );
  }
}

function renderTrace(selected) {
  el.traceSteps.replaceChildren();
  const blockIdx = selected.blockedAtNode ? selected.attackPath.indexOf(selected.blockedAtNode) : -1;
  const maxStep = state.simStepIndex >= 0 ? state.simStepIndex : selected.attackSteps.length - 1;

  if (selected.isFalsePositive) {
    el.traceOutcome.textContent = "Confirmed false positive — exploit fails against backported package";
  } else if (selected.status === "blocked") {
    const blocker = selected.appliedMitigations.find((m) => m.strength === "full");
    el.traceOutcome.textContent = `Intercepted at ${selected.blockedAtNode}: ${blocker.note}`;
  } else if (state.simState === "running") {
    el.traceOutcome.textContent = `Running hop ${state.simStepIndex + 1} of ${selected.attackSteps.length}...`;
  } else {
    el.traceOutcome.textContent = selected.act854.triggered
      ? `Unmitigated path reaches ${selected.asset} — Act 854 triggered`
      : `Unmitigated path reaches ${selected.asset}`;
  }

  selected.attackSteps.forEach((step, idx) => {
    const li = document.createElement("li");
    const isBlockedHere = !selected.isFalsePositive && blockIdx === idx;
    const isAfterBlock = !selected.isFalsePositive && blockIdx >= 0 && idx > blockIdx;

    if (isAfterBlock) {
      li.className = "trace-step";
      li.textContent = `Prevented: ${step.detail}`;
    } else if (isBlockedHere) {
      li.className = "trace-step is-blocked-step";
      const blocker = selected.appliedMitigations.find((m) => m.strength === "full");
      li.textContent = `Blocked — ${blocker.note}`;
    } else if (idx <= maxStep) {
      const isFinalImpact = !selected.isFalsePositive && idx === selected.attackSteps.length - 1 && blockIdx < 0;
      li.className = `trace-step ${isFinalImpact ? "is-impact-step" : "is-reached"}`;
      li.textContent = step.detail;
    } else {
      li.className = "trace-step";
      li.textContent = step.detail;
    }

    el.traceSteps.appendChild(li);
  });
}

function renderSwitches(selected) {
  const relevantIds = new Set(selected.mitigatedBy.map((m) => m.switchId));
  el.switchesGrid.replaceChildren();

  DEFENSE_SWITCHES.forEach((sw) => {
    const isOn = Boolean(state.activeSwitches[sw.id]);
    const isRelevant = relevantIds.has(sw.id);

    const label = document.createElement("label");
    label.className = `switch-card${isOn ? " is-on" : ""}${isRelevant ? " is-relevant" : ""}`;

    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.checked = isOn;
    checkbox.addEventListener("change", () => {
      clearSimTimers();
      state.activeSwitches[sw.id] = checkbox.checked;
      state.simState = "ready";
      state.simStepIndex = -1;
      renderAll();
    });

    const copy = document.createElement("div");
    const layer = document.createElement("div");
    layer.className = "switch-layer";
    layer.textContent = isRelevant
      ? `${sw.layer} · mitigates ${selected.id.replace("-", "\u2011")}`
      : sw.layer;

    const title = document.createElement("p");
    title.className = "switch-title";
    title.textContent = sw.name;

    const desc = document.createElement("p");
    desc.className = "switch-desc";
    desc.textContent = sw.description;

    copy.append(layer, title, desc);

    const pill = document.createElement("span");
    pill.className = "toggle-pill";
    pill.setAttribute("aria-hidden", "true");

    label.append(checkbox, copy, pill);
    el.switchesGrid.appendChild(label);
  });
}

function renderDrawer(selected) {
  el.detailId.textContent = `${selected.id} · ${selected.domain}`;
  el.detailStatus.textContent = selected.severityLabel;
  el.detailStatus.className = `status-tag ${
    selected.isFalsePositive
      ? "st-fp"
      : selected.status === "blocked"
        ? "st-blocked"
        : selected.status === "reduced"
          ? "st-reduced"
          : "st-open"
  }`;

  el.detailSummary.textContent = selected.summary;
  el.detailHook.textContent = `Analyst takeaway: ${selected.interviewHook}`;

  el.btnMarkTp.className = `triage-btn${!selected.isFalsePositive ? " is-active-tp" : ""}`;
  el.btnMarkFp.className = `triage-btn${selected.isFalsePositive ? " is-active-fp" : ""}`;

  // Transparent risk formula cells
  el.detailRiskTotal.textContent = `${selected.trueRisk} / 100`;
  el.detailMathGrid.replaceChildren();
  const cells = [
    ["Base (CVSS x 4.5)", `${selected.baseScore}`],
    ["Exposure factor", `x ${selected.expMult.toFixed(2)} (${selected.exposure.replace("_", " ")})`],
    ["Asset criticality", `x ${selected.assetMult.toFixed(2)} (${selected.assetCriticality.replace("_", " ")})`],
    ["Control reduction", selected.mitigationReduction > 0 ? `- ${selected.mitigationReduction}` : "0 (none active)"]
  ];
  cells.forEach(([lbl, val]) => {
    const cell = document.createElement("div");
    cell.className = "math-cell";
    const l = document.createElement("span");
    l.className = "math-cell-label";
    l.textContent = lbl;
    const v = document.createElement("span");
    v.className = "math-cell-val";
    v.textContent = val;
    cell.append(l, v);
    el.detailMathGrid.appendChild(cell);
  });

  el.detailFormulaLine.textContent = selected.isFalsePositive
    ? "Verdict override: marked false positive -> residual risk = 0"
    : `min(100, ${selected.baseScore} x ${selected.expMult} x ${selected.assetMult} x ${selected.exploitMult}) - ${selected.mitigationReduction} = ${selected.trueRisk}`;

  // Malaysia Act 854 compliance block
  const actClass = selected.act854.triggered
    ? "is-triggered"
    : selected.act854.tier === "Prevented"
      ? "is-prevented"
      : "is-none";

  el.detailActBadge.className = `act-badge ${actClass}`;
  el.detailActBadge.textContent = selected.act854.tier;
  el.detailActCard.className = `act-card ${actClass}`;
  el.detailActTimeline.textContent = selected.act854.timeline;
  el.detailActDetail.textContent = selected.act854.detail;

  el.detailOwasp.textContent = selected.owasp;
  el.detailMitre.textContent = selected.mitre;
  el.detailCvssVector.textContent = selected.cvssVector;
  el.detailEvidence.textContent = selected.evidenceLog;
  el.detailRemediation.textContent = selected.remediation;
}

function runSimulation() {
  clearSimTimers();
  const ranked = getRanked();
  const selected = getSelected(ranked);

  const blockIdx = selected.blockedAtNode ? selected.attackPath.indexOf(selected.blockedAtNode) : -1;
  const targetStep = selected.isFalsePositive
    ? 1
    : blockIdx >= 0
      ? blockIdx
      : selected.attackPath.length - 1;

  state.simState = "running";
  state.simStepIndex = 0;
  renderMap(selected);
  renderTrace(selected);

  for (let step = 1; step <= targetStep; step += 1) {
    const tid = setTimeout(() => {
      state.simStepIndex = step;
      if (step === targetStep) {
        state.simState = selected.isFalsePositive
          ? "fp"
          : blockIdx >= 0
            ? "blocked"
            : "breached";
      }
      renderMap(selected);
      renderTrace(selected);
    }, step * 520);
    state.simTimerIds.push(tid);
  }
}

function generateClientBriefMarkdown() {
  const ranked = rankFindings(FINDINGS, state.activeSwitches, state.triageMap, "true_risk");
  const posture = computeBankPosture(ranked);
  const activeControlNames = DEFENSE_SWITCHES.filter((s) => state.activeSwitches[s.id]).map((s) => s.name);

  const lines = [
    `# Executive Security & Act 854 Brief — ${BANK_PROFILE.name}`,
    ``,
    `- **Engagement:** ${BANK_PROFILE.engagement}`,
    `- **Sector:** ${BANK_PROFILE.sector}`,
    `- **Jurisdiction:** ${BANK_PROFILE.jurisdiction}`,
    `- **Assessment Date:** ${BANK_PROFILE.assessmentDate}`,
    ``,
    `## Current Posture Summary`,
    `- **Average Residual Risk:** ${posture.avgRisk} / 100`,
    `- **Open Exposures:** ${posture.openCount}`,
    `- **Mitigated by Active Controls:** ${posture.blockedCount}`,
    `- **Verified False Positives Removed:** ${posture.falsePositives}`,
    `- **Active Malaysia Act 854 (NCII) Triggers:** ${posture.act854Triggers}`,
    `- **Active Defense Switches:** ${activeControlNames.length ? activeControlNames.join(", ") : "None"}`,
    ``,
    `## Prioritized Findings (True Risk Order)`,
    `| Rank | ID | Finding | Domain | CVSS | True Risk | Status | Act 854 Window |`,
    `|---:|---|---|---|---:|---:|---|---|`
  ];

  ranked.forEach((f) => {
    lines.push(
      `| #${f.trueRank} | ${f.id} | ${f.title} | ${f.domain} | ${f.cvss.toFixed(1)} | ${f.trueRisk} | ${f.severityLabel} | ${f.act854.tier} |`
    );
  });

  lines.push(
    ``,
    `## Key Prioritization Notes`,
    `1. **Beyond raw CVSS:** Isolated back-office findings (F-06, CVSS 9.8) are deprioritized below internet-exposed NCII banking flaws (F-01 SQLi, F-02 BOLA) and Agentic AI tool-abuse paths (F-03, F-04).`,
    `2. **False positive hygiene:** Scanner banner alerts (F-07) are verified against OS package changelogs before client escalation.`,
    `3. **Malaysia Act 854 readiness:** Unmitigated findings affecting Banking & Finance NCII core systems carry Immediate / 6-hour initial and 14-day full NACSA/BNM reporting obligations if exploited.`
  );

  return lines.join("\n");
}

// Event wiring
el.sortTrueRisk.addEventListener("click", () => {
  state.sortMode = "true_risk";
  renderAll();
});

el.sortNaiveCvss.addEventListener("click", () => {
  state.sortMode = "naive_cvss";
  renderAll();
});

document.querySelectorAll(".filter-chip").forEach((chip) => {
  chip.addEventListener("click", () => {
    document.querySelectorAll(".filter-chip").forEach((c) => c.classList.remove("is-active"));
    chip.classList.add("is-active");
    state.domainFilter = chip.dataset.domain;
    renderAll();
  });
});

el.btnSimulate.addEventListener("click", runSimulation);

el.btnReset.addEventListener("click", () => {
  clearSimTimers();
  state.activeSwitches = { waf: false, segmentation: false, patching: false, ai_gate: false };
  state.triageMap = {};
  state.simState = "ready";
  state.simStepIndex = -1;
  renderAll();
});

el.btnMarkTp.addEventListener("click", () => {
  clearSimTimers();
  state.triageMap[state.selectedId] = "true_positive";
  state.simState = "ready";
  state.simStepIndex = -1;
  renderAll();
});

el.btnMarkFp.addEventListener("click", () => {
  clearSimTimers();
  state.triageMap[state.selectedId] = "false_positive";
  state.simState = "ready";
  state.simStepIndex = -1;
  renderAll();
});

el.btnExport.addEventListener("click", () => {
  el.briefPreview.textContent = generateClientBriefMarkdown();
  el.copyFeedback.textContent = "";
  el.exportModal.hidden = false;
});

el.btnCloseModal.addEventListener("click", () => {
  el.exportModal.hidden = true;
});

el.exportModal.addEventListener("click", (e) => {
  if (e.target === el.exportModal) el.exportModal.hidden = true;
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !el.exportModal.hidden) {
    el.exportModal.hidden = true;
  }
});

el.btnCopyBrief.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(el.briefPreview.textContent);
    el.copyFeedback.textContent = "Copied markdown to clipboard.";
  } catch {
    el.copyFeedback.textContent = "Select the text above to copy manually.";
  }
});

el.btnDownloadBrief.addEventListener("click", () => {
  const blob = new Blob([el.briefPreview.textContent], { type: "text/markdown;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "verdict-amanah-bank-brief.md";
  a.click();
  URL.revokeObjectURL(url);
  el.copyFeedback.textContent = "Downloaded verdict-amanah-bank-brief.md.";
});

// Initial render
renderAll();
