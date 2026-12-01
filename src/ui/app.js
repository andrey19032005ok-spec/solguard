"use strict";

const DEMO_SOURCE = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

contract StudioVault {
    address public owner;
    mapping(address => uint256) public balances;

    function withdraw() external {
        (bool ok, ) = msg.sender.call{value: balances[msg.sender]}("");
        require(ok, "call failed");
        balances[msg.sender] = 0;
    }

    function pay(IERC20 token, address to, uint256 amount) external {
        token.transfer(to, amount);
    }

    function draw() external view returns (uint256) {
        return uint256(keccak256(abi.encodePacked(block.timestamp, msg.sender))) % 100;
    }

    function invariant(IERC20 token) external view {
        require(address(this).balance == 1 ether, "exact ETH");
        require(token.balanceOf(address(this)) == 100, "exact tokens");
    }

    function auth() external view {
        require(tx.origin == owner, "not owner");
    }
}`;

const state = {
  report: null,
  selected: null,
  filePath: null,
  targetLine: 0,
  mode: "paste",
  view: "code",
  filter: { severity: "all", confidence: "all", rule: "all", query: "" },
  busy: false,
};

const graphView = {
  scale: 1,
  x: 0,
  y: 0,
  key: null,
  dragging: false,
  moved: false,
  suppressClick: false,
  last: null,
};

const $ = (id) => document.getElementById(id);
const esc = (value) => String(value ?? "")
  .replaceAll("&", "&amp;")
  .replaceAll("<", "&lt;")
  .replaceAll(">", "&gt;")
  .replaceAll('"', "&quot;")
  .replaceAll("'", "&#039;");

function toast(message) {
  const node = $("toast");
  node.textContent = message;
  node.classList.add("show");
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => node.classList.remove("show"), 2600);
}

function setBusy(value) {
  state.busy = value;
  $("scan-btn").disabled = value;
  $("scan-btn").innerHTML = value
    ? '<span class="scan-icon">◌</span> Auditing…'
    : '<span class="scan-icon">⌁</span> Run audit';
  $("engine-state").classList.toggle("busy", value);
  $("engine-state").innerHTML = value
    ? "<i></i> engine running"
    : "<i></i> engine ready";
}

function errorBanner(message) {
  const node = $("error-banner");
  if (!message) {
    node.classList.add("hidden");
    node.textContent = "";
    return;
  }
  node.textContent = message;
  node.classList.remove("hidden");
}

function severityRank(value) {
  return { critical: 4, high: 3, medium: 2, low: 1 }[value] || 0;
}

function activeMode() {
  return document.querySelector(".tab.active").dataset.mode;
}

document.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    state.mode = tab.dataset.mode;
    document.querySelectorAll(".tab").forEach((item) => item.classList.toggle("active", item === tab));
    document.querySelectorAll(".panel").forEach((panel) => {
      panel.classList.toggle("active", panel.dataset.panel === state.mode);
    });
  });
});

$("load-demo").addEventListener("click", () => {
  $("source-editor").value = DEMO_SOURCE;
  $("source-filename").value = "StudioVault.sol";
  toast("Demo contract loaded");
});

$("scan-btn").addEventListener("click", runScan);

async function runScan() {
  if (state.busy) return;
  errorBanner("");
  const mode = activeMode();
  const ai = {
    verify: $("ai-verify").checked,
    deep: $("ai-deep").checked,
    fix: $("ai-fix").checked,
    poc: $("ai-poc").checked,
    model: $("ai-model").value.trim() || "deepseek-chat",
    show_filtered: $("show-filtered").checked,
  };

  let endpoint;
  let payload;
  if (mode === "paste") {
    const source = $("source-editor").value;
    if (!source.trim()) {
      errorBanner("Paste Solidity source first.");
      return;
    }
    endpoint = "/api/scan/source";
    payload = { source, filename: $("source-filename").value.trim() || "Pasted.sol", ai };
  } else if (mode === "path") {
    const path = $("path-input").value.trim();
    if (!path) {
      errorBanner("Enter a local file or project path.");
      return;
    }
    endpoint = "/api/scan/path";
    payload = { path, ai };
  } else {
    const address = $("address-input").value.trim();
    if (!/^0x[0-9a-fA-F]{40}$/.test(address)) {
      errorBanner("Enter a valid 0x address (40 hex characters).");
      return;
    }
    endpoint = "/api/scan/address";
    payload = { address, chain: $("chain-select").value, ai };
  }

  setBusy(true);
  try {
    const response = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await response.json();
    if (!response.ok || !data.ok) {
      throw new Error(data.error || `HTTP ${response.status}`);
    }
    state.report = data;
    state.selected = null;
    state.filePath = data.files?.[0]?.path || null;
    state.filter = { severity: "all", confidence: "all", rule: "all", query: "" };
    $("finding-search").value = "";
    $("severity-filter").value = "all";
    $("confidence-filter").value = "all";
    $("rule-filter").value = "all";
    populateRules(data.findings || []);
    const visible = filteredFindings();
    if (visible.length) {
      selectFinding(visible[0]);
    }
    renderAll();
    if (state.selected) {
      const line = document.getElementById(`line-${state.selected.line}`);
      if (line) line.scrollIntoView({ block: "center" });
    }
    toast(`Audit complete · ${data.summary.total} finding(s) · ${formatElapsed(data)}`);
  } catch (error) {
    errorBanner(String(error.message || error));
    toast("Scan failed");
  } finally {
    setBusy(false);
  }
}

function populateRules(findings) {
  const rules = [...new Set(findings.map((finding) => finding.rule_id))].sort();
  const select = $("rule-filter");
  select.innerHTML = '<option value="all">All rules</option>' +
    rules.map((rule) => `<option value="${esc(rule)}">${esc(rule)}</option>`).join("");
}

function filteredFindings() {
  if (!state.report) return [];
  const query = state.filter.query.toLowerCase();
  return state.report.findings
    .filter((finding) => state.filter.severity === "all" || finding.severity === state.filter.severity)
    .filter((finding) => state.filter.confidence === "all" || finding.confidence === state.filter.confidence)
    .filter((finding) => state.filter.rule === "all" || finding.rule_id === state.filter.rule)
    .filter((finding) => !query ||
      `${finding.title} ${finding.rule_id} ${finding.file} ${finding.description}`.toLowerCase().includes(query))
    .sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || a.line - b.line);
}

function syncSelectionToFilter() {
  const visible = filteredFindings();
  if (!visible.includes(state.selected)) {
    state.selected = visible[0] || null;
    if (state.selected) {
      const file = findFile(state.selected);
      if (file) state.filePath = file.path;
    }
  }
  renderAll();
}

function renderAll() {
  renderStats();
  renderFileSelect();
  renderFindings();
  renderCode();
  renderDetail();
  $("export-json").disabled = !state.report;
  $("export-sarif").disabled = !state.report?.sarif;
  $("export-markdown").disabled = !state.report?.markdown;
  $("open-report").disabled = !state.report?.report_html;
  renderGraph();
  applyView();
}

function renderStats() {
  const report = state.report;
  const summary = report?.summary || { total: "—", critical: "—", high: "—", medium: "—", low: "—" };
  $("stat-total").textContent = summary.total;
  $("stat-critical").textContent = summary.critical;
  $("stat-high").textContent = summary.high;
  $("stat-medium").textContent = summary.medium;
  $("stat-low").textContent = summary.low;
  $("stat-speed").textContent = report ? formatElapsed(report) : "—";
  $("findings-sub").textContent = report
    ? `${report.files_scanned} file(s) · ${report.summary.total} finding(s)`
    : "waiting for a scan";
}

function formatElapsed(report) {
  if (!report) return "—";
  if (report.elapsed_ms < 1 && report.elapsed_us) return `${report.elapsed_us} µs`;
  return `${Number(report.elapsed_ms).toFixed(2)} ms`;
}

function renderFileSelect() {
  const select = $("file-select");
  if (!state.report?.files?.length) {
    select.innerHTML = "<option>No file</option>";
    select.disabled = true;
    return;
  }
  select.disabled = false;
  select.innerHTML = state.report.files.map((file) => {
    const name = file.path.split(/[\\/]/).pop();
    return `<option value="${esc(file.path)}"${file.path === state.filePath ? " selected" : ""}>${esc(name)} · ${esc(file.path)}</option>`;
  }).join("");
}

$("file-select").addEventListener("change", (event) => {
  state.filePath = event.target.value;
  state.targetLine = 0;
  const first = filteredFindings().find((finding) => findFile(finding)?.path === state.filePath);
  if (first) {
    state.selected = first;
  } else {
    state.selected = null;
  }
  renderAll();
});

$("view-code").addEventListener("click", () => {
  state.view = "code";
  applyView();
});
$("view-graph").addEventListener("click", () => {
  state.view = "graph";
  applyView();
});

function applyView() {
  const graph = state.view === "graph";
  $("code-scroll").classList.toggle("hidden", graph);
  $("graph-panel").classList.toggle("hidden", !graph);
  $("detail").classList.toggle("hidden", graph || !state.selected);
  $("view-code").classList.toggle("active", !graph);
  $("view-graph").classList.toggle("active", graph);
  if (graph) renderGraph();
}

function renderGraph() {
  const svg = $("call-graph");
  const empty = $("graph-empty");
  const workspaceGraph = state.report?.workspace_graph;
  const graph = workspaceGraph?.nodes?.length
    ? workspaceGraph
    : (state.report?.call_graph?.find((item) => item.file === state.filePath)
      || state.report?.call_graph?.[0]);
  if (!graph?.nodes?.length) {
    svg.innerHTML = "";
    graphView.key = null;
    resetGraphView();
    empty.classList.remove("hidden");
    return;
  }
  empty.classList.add("hidden");
  const graphKey = workspaceGraph?.nodes?.length ? "workspace" : graph.file;
  if (graphView.key !== graphKey) {
    graphView.key = graphKey;
    resetGraphView();
  }

  const nodes = graph.nodes;
  const byId = new Map(nodes.map((node) => [node.id, node]));
  const edges = (graph.edges || []).filter((edge) => byId.has(edge.from) && byId.has(edge.to));
  const cache = new Map();
  const levelOf = (id, stack = new Set()) => {
    if (cache.has(id)) return cache.get(id);
    if (stack.has(id)) return 0;
    const parents = edges.filter((edge) => edge.to === id).map((edge) => edge.from);
    const nextStack = new Set([...stack, id]);
    const level = parents.length
      ? Math.max(...parents.map((parent) => levelOf(parent, nextStack) + 1))
      : 0;
    cache.set(id, level);
    return level;
  };

  const groups = new Map();
  for (const node of nodes) {
    const level = levelOf(node.id);
    if (!groups.has(level)) groups.set(level, []);
    groups.get(level).push(node);
  }

  const nodeWidth = 188;
  const nodeHeight = 44;
  const gapX = 90;
  const gapY = 54;
  const positions = new Map();
  let maxY = 0;
  for (const [level, group] of [...groups.entries()].sort((a, b) => a[0] - b[0])) {
    group.forEach((node, index) => {
      const x = 34 + level * (nodeWidth + gapX);
      const y = 34 + index * (nodeHeight + gapY);
      positions.set(node.id, { x, y });
      maxY = Math.max(maxY, y + nodeHeight);
    });
  }
  const maxX = Math.max(...[...positions.values()].map((position) => position.x + nodeWidth)) + 40;
  const height = Math.max(maxY + 40, 240);
  svg.setAttribute("viewBox", `0 0 ${maxX} ${height}`);
  svg.setAttribute("width", maxX);
  svg.setAttribute("height", height);

  const defs = `<defs><marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 0 L 10 5 L 0 10 z" fill="rgba(125,141,163,.5)"/></marker></defs>`;
  const edgeHtml = edges.map((edge) => {
    const from = positions.get(edge.from);
    const to = positions.get(edge.to);
    if (!from || !to) return "";
    const x1 = from.x + nodeWidth;
    const y1 = from.y + nodeHeight / 2;
    const x2 = to.x;
    const y2 = to.y + nodeHeight / 2;
    return `<path class="edge ${esc(edge.kind || "internal")}" marker-end="url(#arrow)" d="M ${x1} ${y1} C ${x1 + 46} ${y1}, ${x2 - 46} ${y2}, ${x2} ${y2}"/>`;
  }).join("");

  const nodeHtml = nodes.map((node) => {
    const position = positions.get(node.id);
    const severity = (node.max_severity || "").toLowerCase();
    const classes = ["node", severity, node.external ? "external" : "", node.kind === "cross_target" ? "cross-target" : ""].filter(Boolean).join(" ");
    const label = String(node.label || node.name || "?").replace(/^.*\./, "");
    const truncated = label.length > 23 ? `${label.slice(0, 22)}…` : label;
    const sub = node.inherited ? "inherited" : (node.contract || "");
    const count = node.issues > 0 ? `${node.issues} issue${node.issues > 1 ? "s" : ""}` : (node.external ? "external call" : "");
    return `<g class="${classes}" data-node="${node.id}" data-name="${esc(node.name)}" data-file="${esc(node.file || graph.file)}" data-line="${node.line || 0}" data-kind="${esc(node.kind || "function")}">
      <title>${esc(node.label || node.name)} · ${esc(count)}</title>
      <rect x="${position.x}" y="${position.y}" width="${nodeWidth}" height="${nodeHeight}" rx="8"/>
      <text x="${position.x + 12}" y="${position.y + 17}">${esc(truncated)}</text>
      <text class="sub" x="${position.x + 12}" y="${position.y + 31}">${esc(sub)}</text>
      <text class="count" x="${position.x + nodeWidth - 10}" y="${position.y + 17}" text-anchor="end">${esc(count)}</text>
    </g>`;
  }).join("");

  svg.innerHTML = `<g id="graph-viewport">${defs}${edgeHtml}${nodeHtml}</g>`;
  applyGraphTransform();
  svg.querySelectorAll(".node").forEach((node) => {
    node.addEventListener("click", () => {
      if (graphView.suppressClick) return;
      const kind = node.dataset.kind;
      const file = node.dataset.file;
      const line = Number(node.dataset.line) || 0;
      if (file && line > 0) {
        const targetFile = state.report.files.find((item) => item.path === file);
        if (!targetFile) {
          toast(`Contract file is not in the report: ${file}`);
          return;
        }
        state.filePath = file;
        state.targetLine = line;
        const name = node.dataset.name;
        state.selected = state.report.findings.find((finding) =>
          finding.function === name && findFile(finding)?.path === file
        ) || null;
        state.view = "code";
        applyView();
        renderFindings();
        renderCode();
        return;
      }
      if (kind === "external") {
        toast(`External call: ${node.dataset.name}`);
      }
    });
  });
}

function resetGraphView() {
  graphView.scale = 1;
  graphView.x = 0;
  graphView.y = 0;
  applyGraphTransform();
}

function applyGraphTransform() {
  const viewport = $("call-graph")?.querySelector("#graph-viewport");
  if (!viewport) return;
  viewport.setAttribute(
    "transform",
    `translate(${graphView.x} ${graphView.y}) scale(${graphView.scale})`
  );
}

function svgPoint(svg, event) {
  const point = svg.createSVGPoint();
  point.x = event.clientX;
  point.y = event.clientY;
  const matrix = svg.getScreenCTM();
  return matrix ? point.matrixTransform(matrix.inverse()) : { x: 0, y: 0 };
}

function zoomGraphAt(factor, point) {
  const next = Math.min(4, Math.max(0.35, graphView.scale * factor));
  const ratio = next / graphView.scale;
  graphView.x = point.x - (point.x - graphView.x) * ratio;
  graphView.y = point.y - (point.y - graphView.y) * ratio;
  graphView.scale = next;
  applyGraphTransform();
}

function zoomGraphCenter(factor) {
  const svg = $("call-graph");
  const rect = svg.getBoundingClientRect();
  zoomGraphAt(factor, svgPoint(svg, {
    clientX: rect.left + rect.width / 2,
    clientY: rect.top + rect.height / 2,
  }));
}

function setupGraphControls() {
  const svg = $("call-graph");
  $("graph-zoom-in").addEventListener("click", () => zoomGraphCenter(1.2));
  $("graph-zoom-out").addEventListener("click", () => zoomGraphCenter(0.83));
  $("graph-reset").addEventListener("click", resetGraphView);

  svg.addEventListener("wheel", (event) => {
    event.preventDefault();
    zoomGraphAt(event.deltaY < 0 ? 1.12 : 0.89, svgPoint(svg, event));
  }, { passive: false });

  svg.addEventListener("pointerdown", (event) => {
    if (event.button !== 0) return;
    graphView.dragging = true;
    graphView.moved = false;
    graphView.last = svgPoint(svg, event);
    svg.classList.add("dragging");
    try {
      svg.setPointerCapture(event.pointerId);
    } catch {
      // Pointer capture is optional.
    }
  });

  svg.addEventListener("pointermove", (event) => {
    if (!graphView.dragging || !graphView.last) return;
    const point = svgPoint(svg, event);
    const dx = point.x - graphView.last.x;
    const dy = point.y - graphView.last.y;
    if (Math.abs(dx) + Math.abs(dy) > 0.5) graphView.moved = true;
    graphView.x += dx;
    graphView.y += dy;
    graphView.last = point;
    applyGraphTransform();
  });

  const endDrag = (event) => {
    if (!graphView.dragging) return;
    graphView.dragging = false;
    graphView.last = null;
    graphView.suppressClick = graphView.moved;
    svg.classList.remove("dragging");
    try {
      svg.releasePointerCapture(event.pointerId);
    } catch {
      // Pointer capture is optional.
    }
  };
  svg.addEventListener("pointerup", endDrag);
  svg.addEventListener("pointercancel", endDrag);
  svg.addEventListener("click", () => {
    graphView.suppressClick = false;
  }, false);
}

function renderFindings() {
  const node = $("finding-list");
  const findings = filteredFindings();
  if (!state.report) {
    node.innerHTML = `<div class="empty-state"><div class="empty-orb"></div><b>No report yet</b><span>Run a scan to populate the auditor.</span></div>`;
    return;
  }
  if (!findings.length) {
    node.innerHTML = `<div class="empty-state"><div class="empty-orb"></div><b>No matching findings</b><span>Adjust filters or scan another target.</span></div>`;
    return;
  }

  node.innerHTML = findings.map((finding, index) => {
    const file = findFile(finding);
    const basename = file ? file.path.split(/[\\/]/).pop() : finding.file.split(/[\\/]/).pop();
    const badge = finding.ai_status === "confirmed"
      ? '<span class="ai-badge confirmed">AI CONFIRMED</span>'
      : finding.ai_status === "filtered"
        ? '<span class="ai-badge filtered">AI FILTERED</span>'
        : "";
    const confidence = finding.confidence
      ? `<span class="conf ${esc(finding.confidence)}">${esc(finding.confidence.toUpperCase())} CONF</span>`
      : "";
    return `<article class="finding-card${state.selected === finding ? " active" : ""}" data-index="${index}">
      <div class="finding-top">
        <span class="sev ${esc(finding.severity)}">${esc(finding.severity.toUpperCase())}</span>
        <span class="rule">${esc(finding.rule_id)}</span>
        ${confidence}
        ${badge}
      </div>
      <div class="finding-title">${esc(finding.title)}</div>
      <div class="finding-loc">${esc(basename)}:${finding.line}:${finding.column}</div>
    </article>`;
  }).join("");

  node.querySelectorAll(".finding-card").forEach((card) => {
    card.addEventListener("click", () => {
      const finding = findings[Number(card.dataset.index)];
      if (finding) selectFinding(finding);
    });
  });
}

function selectFinding(finding) {
  state.selected = finding;
  state.targetLine = 0;
  state.view = "code";
  const file = findFile(finding);
  if (file) state.filePath = file.path;
  renderFindings();
  renderFileSelect();
  renderCode();
  renderDetail();
  applyView();
  const line = document.getElementById(`line-${finding.line}`);
  if (line) line.scrollIntoView({ block: "center", behavior: "smooth" });
}

function findFile(finding) {
  if (!state.report?.files) return null;
  return state.report.files.find((file) => file.path === finding.file)
    || state.report.files.find((file) => file.path.split(/[\\/]/).pop() === finding.file.split(/[\\/]/).pop())
    || state.report.files[0]
    || null;
}

function renderCode() {
  const container = $("code-scroll");
  const file = state.report?.files?.find((item) => item.path === state.filePath) || state.report?.files?.[0];
  if (!file) {
    container.innerHTML = `<div class="code-empty"><div class="terminal-mark">&gt;_</div><div>Source and highlighted spans will appear here.</div></div>`;
    $("viewer-meta").textContent = "—";
    return;
  }

  const lines = file.source.split(/\r?\n/);
  const ranges = [];
  if (state.selected) {
    for (const span of state.selected.secondary_spans || []) {
      ranges.push(rangeFor(span, "mark-secondary", span.message, false));
    }
    ranges.push(rangeFor(state.selected, "mark-primary", state.selected.description, true));
  }

  const html = lines.map((line, index) => {
    const lineNo = index + 1;
    const chars = Array.from(line);
    const classes = new Array(chars.length).fill("");
    for (const range of ranges) {
      applyRange(range, lineNo, chars.length, classes);
    }
    let content = "";
    let offset = 0;
    while (offset < chars.length) {
      const cls = classes[offset];
      let end = offset + 1;
      while (end < chars.length && classes[end] === cls) end += 1;
      const text = esc(chars.slice(offset, end).join(""));
      if (cls) {
        const range = cls === "mark-primary"
          ? ranges.find((item) => item.primary)
          : ranges.find((item) => !item.primary);
        content += `<span class="${cls}" title="${esc(range?.title || "")}">${text || " "}</span>`;
      } else {
        content += text;
      }
      offset = end;
    }
    if (!content) content = " ";
    return `<div class="code-line${lineNo === state.targetLine ? " target-line" : ""}" id="line-${lineNo}"><span class="line-no">${lineNo}</span><span class="line-code">${content}</span></div>`;
  }).join("");

  container.innerHTML = html;
  $("viewer-meta").textContent = `${lines.length} lines · UTF-8 · ${file.path.split(/[\\/]/).pop()}`;
  if (state.targetLine > 0) {
    requestAnimationFrame(() => {
      document.getElementById(`line-${state.targetLine}`)?.scrollIntoView({ block: "center" });
    });
  }
}

function rangeFor(span, className, title, primary) {
  const startLine = Math.max(1, Number(span.line) || 1);
  const endLine = Math.max(startLine, Number(span.end_line) || startLine);
  return {
    startLine,
    endLine,
    startColumn: Math.max(1, Number(span.column) || 1),
    endColumn: Math.max(1, Number(span.end_column) || Number(span.column) + 1),
    className,
    title,
    primary,
  };
}

function applyRange(range, lineNo, length, classes) {
  if (lineNo < range.startLine || lineNo > range.endLine) return;
  let start = lineNo === range.startLine ? range.startColumn - 1 : 0;
  let end = lineNo === range.endLine ? range.endColumn - 1 : length;
  start = Math.max(0, Math.min(start, length));
  end = Math.max(start + (length ? 1 : 0), Math.min(end, length));
  if (start === end && length) return;
  for (let index = start; index < end; index += 1) {
    if (classes[index] === "mark-primary") continue;
    classes[index] = range.className;
  }
}

function renderDetail() {
  const node = $("detail");
  const finding = state.selected;
  if (!finding) {
    node.classList.add("hidden");
    node.innerHTML = "";
    return;
  }
  node.classList.remove("hidden");
  const badge = finding.ai_status
    ? `<span class="ai-badge ${esc(finding.ai_status)}">AI ${esc(finding.ai_status.toUpperCase())}</span>`
    : "";
  const pocBadge = finding.poc_verified === true
    ? '<span class="poc-badge verified">POC VERIFIED</span>'
    : finding.poc_verified === false
      ? '<span class="poc-badge unverified">POC UNVERIFIED</span>'
      : "";
  const pocTrace = finding.poc_log
    ? `<details class="poc-trace"><summary>forge test trace</summary><pre>${esc(finding.poc_log)}</pre></details>`
    : "";
  const pocReason = finding.poc_reason
    ? `<div class="ai-reason"><b>PoC:</b> ${esc(finding.poc_reason)}</div>`
    : "";

  const patch = finding.ai_patch ? `
    <div class="ai-output">
      <div class="ai-output-head"><span>Unified patch</span><button class="copy-btn" data-copy="${esc(finding.ai_patch)}">Copy</button></div>
      <pre class="diff">${renderDiff(finding.ai_patch)}</pre>
    </div>` : "";
  const poc = finding.ai_poc ? `
    <div class="ai-output">
      <div class="ai-output-head"><span>Foundry PoC</span><button class="copy-btn" data-copy="${esc(finding.ai_poc)}">Copy</button></div>
      <pre class="poc">${esc(finding.ai_poc)}</pre>
    </div>` : "";
  const reason = finding.ai_reason
    ? `<div class="ai-reason"><b>AI:</b> ${esc(finding.ai_reason)}</div>` : "";

  node.innerHTML = `
    <div class="detail-head">
      <div>
        <h3>${esc(finding.title)}</h3>
        <div class="meta">${esc(finding.rule_id)} · ${esc(finding.file)}:${finding.line}:${finding.column}</div>
      </div>
      <div style="display:flex;gap:6px;align-items:center">
        <span class="sev ${esc(finding.severity)}">${esc(finding.severity.toUpperCase())}</span>
        ${finding.confidence ? `<span class="conf ${esc(finding.confidence)}">${esc(finding.confidence.toUpperCase())} CONF</span>` : ""}
        ${badge}
        ${pocBadge}
      </div>
    </div>
    <p>${esc(finding.description)}</p>
    <div class="recommend">${esc(finding.recommendation)}</div>
    <div class="actions">
      <button class="action-btn" data-action="verify">AI Verify</button>
      <button class="action-btn" data-action="fix">Generate Patch</button>
      <button class="action-btn" data-action="poc">Generate Foundry PoC</button>
      <button class="action-btn" data-action="poc-verify">Run &amp; Verify PoC</button>
    </div>
    ${reason}
    ${pocReason}
    ${patch}
    ${poc}
    ${pocTrace}`;

  node.querySelectorAll("[data-action]").forEach((button) => {
    button.addEventListener("click", () => runAiAction(button.dataset.action, button));
  });
  node.querySelectorAll("[data-copy]").forEach((button) => {
    button.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(button.dataset.copy);
        toast("Copied to clipboard");
      } catch {
        toast("Clipboard is unavailable");
      }
    });
  });
}

function renderDiff(patch) {
  return patch.split(/\r?\n/).map((line) => {
    const escaped = esc(line);
    if (line.startsWith("@@")) return `<span class="hunk">${escaped}</span>`;
    if (line.startsWith("+")) return `<span class="add">${escaped}</span>`;
    if (line.startsWith("-")) return `<span class="del">${escaped}</span>`;
    return `<span class="ctx">${escaped}</span>`;
  }).join("\n");
}

async function runAiAction(action, button) {
  if (!state.selected) return;
  const file = findFile(state.selected);
  if (!file) {
    toast("Source file is not available");
    return;
  }
  const original = button.textContent;
  button.disabled = true;
  button.textContent = action === "poc-verify" ? "Verifying…" : "Thinking…";
  errorBanner("");
  try {
    const response = await fetch("/api/ai/action", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        action,
        source: file.source,
        finding: state.selected,
        model: $("ai-model").value.trim() || "deepseek-chat",
      }),
    });
    const data = await response.json();
    if (!response.ok || !data.ok) throw new Error(data.error || `HTTP ${response.status}`);
    Object.assign(state.selected, data.finding);
    renderFindings();
    renderDetail();
    toast(`AI ${action} completed`);
  } catch (error) {
    errorBanner(String(error.message || error));
  } finally {
    button.disabled = false;
    button.textContent = original;
  }
}

$("finding-search").addEventListener("input", (event) => {
  state.filter.query = event.target.value;
  syncSelectionToFilter();
});
$("severity-filter").addEventListener("change", (event) => {
  state.filter.severity = event.target.value;
  syncSelectionToFilter();
});
$("confidence-filter").addEventListener("change", (event) => {
  state.filter.confidence = event.target.value;
  syncSelectionToFilter();
});
$("rule-filter").addEventListener("change", (event) => {
  state.filter.rule = event.target.value;
  syncSelectionToFilter();
});

$("export-json").addEventListener("click", () => {
  if (!state.report) return;
  download("solguard-report.json", JSON.stringify(state.report, null, 2), "application/json");
  toast("JSON exported");
});
$("export-sarif").addEventListener("click", () => {
  if (!state.report?.sarif) return;
  download("solguard-report.sarif", JSON.stringify(state.report.sarif, null, 2), "application/sarif+json");
  toast("SARIF exported");
});
$("export-markdown").addEventListener("click", () => {
  if (!state.report?.markdown) return;
  download("solguard-audit-report.md", state.report.markdown, "text/markdown");
  toast("Markdown audit report exported");
});
$("open-report").addEventListener("click", () => {
  if (!state.report?.report_html) return;
  $("report-frame").srcdoc = state.report.report_html;
  $("report-modal").classList.remove("hidden");
});
$("close-report").addEventListener("click", () => $("report-modal").classList.add("hidden"));
$("print-report").addEventListener("click", () => {
  const frame = $("report-frame");
  frame.contentWindow?.focus();
  frame.contentWindow?.print();
});
$("report-modal").addEventListener("click", (event) => {
  if (event.target === $("report-modal")) $("report-modal").classList.add("hidden");
});
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") $("report-modal").classList.add("hidden");
});

function download(filename, content, type) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 500);
}

// First paint
$("source-editor").value = DEMO_SOURCE;
setupGraphControls();
renderAll();
