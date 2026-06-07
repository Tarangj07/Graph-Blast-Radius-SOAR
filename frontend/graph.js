/**
 * D3.js force-directed graph renderer for blast radius visualization.
 *
 * Usage:
 *   const renderer = new BlastGraph("#graph-svg", "#tooltip");
 *   renderer.load("192.168.10.1", 3);
 */

// ── Color scales ──────────────────────────────────────────────

const CRITICALITY_COLORS = {
  10: "#f85149",   // red — most critical
  9:  "#f0883e",   // orange-red
  8:  "#f0883e",   // orange
  7:  "#d29922",   // yellow
  6:  "#d29922",
  5:  "#58a6ff",   // blue
  4:  "#58a6ff",
  3:  "#3fb950",   // green
  2:  "#3fb950",
  1:  "#8b949e",   // grey
};

const REL_COLORS = {
  CONNECTS_TO:            "#58a6ff",
  AUTHENTICATES_THROUGH:  "#bc8cff",
  TRUSTS:                 "#f0883e",
  DEPENDS_ON:             "#3fb950",
  MEMBER_OF:              "#8b949e",
};

function criticalityColor(c) {
  return CRITICALITY_COLORS[c] || "#8b949e";
}

function scoreColor(score) {
  if (score >= 7)  return "#f85149";
  if (score >= 4)  return "#f0883e";
  if (score >= 2)  return "#d29922";
  return "#3fb950";
}

function scoreClass(score) {
  if (score >= 7)  return "score-critical";
  if (score >= 4)  return "score-high";
  if (score >= 2)  return "score-medium";
  return "score-low";
}

// ── Main graph class ──────────────────────────────────────────

class BlastGraph {
  constructor(svgSelector, tooltipSelector = null) {
    this.svgEl = document.querySelector(svgSelector);
    this.tooltipEl = tooltipSelector ? document.querySelector(tooltipSelector) : null;
    this.container = this.svgEl.parentElement;

    this.width = this.container.clientWidth;
    this.height = this.container.clientHeight;

    this.simulation = null;
    this.svg = null;
    this.g = null;        // zoom group
    this.linkGroup = null;
    this.nodeGroup = null;
    this.labelGroup = null;

    this.nodes = [];
    this.links = [];
    this.targetIp = null;
    this.report = null;

    this.selectedNode = null;

    this._initSvg();
    this._initZoom();

    // Responsive resize
    window.addEventListener("resize", () => this._onResize());
  }

  // ── SVG setup ───────────────────────────────────────────────

  _initSvg() {
    this.svg = d3.select(this.svgEl)
      .attr("viewBox", [0, 0, this.width, this.height]);

    // Arrow markers for each relationship type
    const defs = svg.append("defs");
    for (const [type, color] of Object.entries(REL_COLORS)) {
      defs.append("marker")
        .attr("id", `arrow-${type}`)
        .attr("viewBox", "0 -5 10 10")
        .attr("refX", 20)
        .attr("refY", 0)
        .attr("markerWidth", 6)
        .attr("markerHeight", 6)
        .attr("orient", "auto")
        .append("path")
        .attr("d", "M0,-5L10,0L0,5")
        .attr("fill", color);
    }

    this.g = this.svg.append("g");

    this.linkGroup  = this.g.append("g").attr("class", "links");
    this.nodeGroup  = this.g.append("g").attr("class", "nodes");
    this.labelGroup = this.g.append("g").attr("class", "labels");
  }

  _initZoom() {
    const zoom = d3.zoom()
      .scaleExtent([0.2, 4])
      .on("zoom", (event) => {
        this.g.attr("transform", event.transform);
      });

    this.svg.call(zoom);
  }

  _onResize() {
    this.width = this.container.clientWidth;
    this.height = this.container.clientHeight;
    this.svg.attr("viewBox", [0, 0, this.width, this.height]);
    if (this.simulation) {
      this.simulation.force("center", d3.forceCenter(this.width / 2, this.height / 2));
      this.simulation.alpha(0.3).restart();
    }
  }

  // ── Data loading ────────────────────────────────────────────

  async load(ip, hops = 3) {
    this.targetIp = ip;
    this._showLoading(true);

    try {
      this.report = await BlastAPI.fetchBlastRadius(ip, hops);
      this._buildGraphData();
      this._render();
      this._updateUI();
    } catch (err) {
      console.error("Failed to load blast radius:", err);
      this._showError(err.message);
    } finally {
      this._showLoading(false);
    }
  }

  _buildGraphData() {
    const report = this.report;

    // Build nodes: target + affected assets
    const targetNode = {
      ip: report.target_ip,
      hostname: report.target_ip,
      service: "TARGET",
      criticality: 0,
      blast_score: 0,
      isTarget: true,
    };

    const affectedNodes = (report.top_affected || []).map((a) => ({
      ...a,
      isTarget: false,
    }));

    this.nodes = [targetNode, ...affectedNodes];

    // Build links: connect target to 1-hop assets, chain others by hop_distance
    this.links = [];
    const byHops = {};
    for (const n of affectedNodes) {
      const h = n.hop_distance || 1;
      if (!byHops[h]) byHops[h] = [];
      byHops[h].push(n);
    }

    // Connect target to 1-hop nodes
    for (const n of (byHops[1] || [])) {
      this.links.push({ source: report.target_ip, target: n.ip, rel_type: "CONNECTS_TO" });
    }

    // Connect hop N to hop N+1 (chain)
    const sortedHopKeys = Object.keys(byHops).map(Number).sort((a, b) => a - b);
    for (let i = 0; i < sortedHopKeys.length - 1; i++) {
      const current = byHops[sortedHopKeys[i]];
      const next = byHops[sortedHopKeys[i + 1]];
      // Simple chain: connect each node in current to first node in next
      for (const c of current) {
        for (const n of next) {
          this.links.push({ source: c.ip, target: n.ip, rel_type: "CONNECTS_TO" });
        }
      }
    }
  }

  // ── Rendering ───────────────────────────────────────────────

  _render() {
    // Stop previous simulation
    if (this.simulation) this.simulation.stop();

    const nodes = this.nodes;
    const links = this.links;

    // ── Links ─────────────────────────────────────────────────

    const link = this.linkGroup
      .selectAll("line")
      .data(links, (d) => `${d.source.ip || d.source}-${d.target.ip || d.target}`);

    link.exit().remove();

    const linkEnter = link.enter()
      .append("line")
      .attr("stroke", (d) => REL_COLORS[d.rel_type] || "#30363d")
      .attr("stroke-width", 1.5)
      .attr("stroke-opacity", 0.6)
      .attr("marker-end", (d) => `url(#arrow-${d.rel_type})`);

    const linkMerge = linkEnter.merge(link);

    // ── Nodes ─────────────────────────────────────────────────

    const node = this.nodeGroup
      .selectAll("circle")
      .data(nodes, (d) => d.ip);

    node.exit()
      .transition().duration(300)
      .attr("r", 0)
      .remove();

    const nodeEnter = node.enter()
      .append("circle")
      .attr("r", 0)
      .attr("fill", (d) => d.isTarget ? "#f85149" : criticalityColor(d.criticality))
      .attr("stroke", (d) => d.isTarget ? "#fff" : "#0d1117")
      .attr("stroke-width", (d) => d.isTarget ? 3 : 2)
      .style("cursor", "pointer")
      .call(
        d3.drag()
          .on("start", (event, d) => this._dragStarted(event, d))
          .on("drag", (event, d) => this._dragged(event, d))
          .on("end", (event, d) => this._dragEnded(event, d))
      );

    nodeEnter
      .on("mouseover", (event, d) => this._showTooltip(event, d))
      .on("mouseout", () => this._hideTooltip())
      .on("click", (event, d) => this._selectNode(d));

    nodeEnter
      .transition().duration(500)
      .attr("r", (d) => d.isTarget ? 20 : Math.max(8, Math.min(20, d.criticality * 2)));

    const nodeMerge = nodeEnter.merge(node);

    // ── Labels ────────────────────────────────────────────────

    const label = this.labelGroup
      .selectAll("text")
      .data(nodes, (d) => d.ip);

    label.exit().remove();

    const labelEnter = label.enter()
      .append("text")
      .text((d) => d.hostname || d.ip)
      .attr("font-size", (d) => d.isTarget ? 12 : 10)
      .attr("fill", "#e6edf3")
      .attr("text-anchor", "middle")
      .attr("dy", (d) => d.isTarget ? -26 : -14)
      .attr("font-weight", (d) => d.isTarget ? 700 : 400)
      .style("pointer-events", "none")
      .style("text-shadow", "0 1px 3px rgba(0,0,0,0.8)");

    const labelMerge = labelEnter.merge(label);

    // ── Force simulation ──────────────────────────────────────

    this.simulation = d3.forceSimulation(nodes)
      .force("link", d3.forceLink(links)
        .id((d) => d.ip)
        .distance(100))
      .force("charge", d3.forceManyBody().strength(-300))
      .force("center", d3.forceCenter(this.width / 2, this.height / 2))
      .force("collision", d3.forceCollide().radius((d) => d.isTarget ? 25 : 15))
      .on("tick", () => {
        linkMerge
          .attr("x1", (d) => d.source.x)
          .attr("y1", (d) => d.source.y)
          .attr("x2", (d) => d.target.x)
          .attr("y2", (d) => d.target.y);

        nodeMerge
          .attr("cx", (d) => d.x)
          .attr("cy", (d) => d.y);

        labelMerge
          .attr("x", (d) => d.x)
          .attr("y", (d) => d.y);
      });
  }

  // ── Interactions ────────────────────────────────────────────

  _dragStarted(event, d) {
    if (!event.active) this.simulation.alphaTarget(0.3).restart();
    d.fx = d.x;
    d.fy = d.y;
  }

  _dragged(event, d) {
    d.fx = event.x;
    d.fy = event.y;
  }

  _dragEnded(event, d) {
    if (!event.active) this.simulation.alphaTarget(0);
    d.fx = null;
    d.fy = null;
  }

  _showTooltip(event, d) {
    if (!this.tooltipEl) return;
    const el = this.tooltipEl;
    el.innerHTML = `
      <div class="tooltip-title">${d.ip}</div>
      <div class="tooltip-line">Hostname: ${d.hostname || "—"}</div>
      <div class="tooltip-line">Service: ${d.service || "—"}</div>
      <div class="tooltip-line">Criticality: ${d.criticality}</div>
      ${d.blast_score ? `<div class="tooltip-line">Blast score: <strong>${d.blast_score}</strong></div>` : ""}
      ${d.hop_distance ? `<div class="tooltip-line">Hops: ${d.hop_distance}</div>` : ""}
      ${d.owner ? `<div class="tooltip-line">Owner: ${d.owner}</div>` : ""}
    `;
    el.style.display = "block";
    el.style.left = `${event.pageX + 12}px`;
    el.style.top = `${event.pageY - 10}px`;
  }

  _hideTooltip() {
    if (this.tooltipEl) this.tooltipEl.style.display = "none";
  }

  _selectNode(d) {
    this.selectedNode = d;

    // Highlight in graph
    this.nodeGroup.selectAll("circle")
      .attr("stroke", (n) => n === d ? "#58a6ff" : (n.isTarget ? "#fff" : "#0d1117"))
      .attr("stroke-width", (n) => n === d ? 4 : (n.isTarget ? 3 : 2));

    // Highlight in sidebar
    document.querySelectorAll(".asset-item").forEach((el) => {
      el.classList.toggle("selected", el.dataset.ip === d.ip);
    });

    // Populate detail panel
    this._renderDetailPanel(d);
  }

  _renderDetailPanel(d) {
    const panel = document.getElementById("detail-panel");
    if (!panel) return;
    panel.innerHTML = `
      <h3>Asset Detail</h3>
      <div class="detail-row"><span class="detail-key">IP</span><span class="detail-value">${d.ip}</span></div>
      <div class="detail-row"><span class="detail-key">Hostname</span><span class="detail-value">${d.hostname || "—"}</span></div>
      <div class="detail-row"><span class="detail-key">Service</span><span class="detail-value">${d.service || "—"}</span></div>
      <div class="detail-row"><span class="detail-key">Criticality</span><span class="detail-value">${d.criticality}</span></div>
      <div class="detail-row"><span class="detail-key">Owner</span><span class="detail-value">${d.owner || "—"}</span></div>
      ${d.blast_score !== undefined ? `<div class="detail-row"><span class="detail-key">Blast Score</span><span class="detail-value" style="color:${scoreColor(d.blast_score)}">${d.blast_score}</span></div>` : ""}
      ${d.hop_distance ? `<div class="detail-row"><span class="detail-key">Hop Distance</span><span class="detail-value">${d.hop_distance}</span></div>` : ""}
    `;
  }

  // ── UI updates ──────────────────────────────────────────────

  _updateUI() {
    const r = this.report;
    if (!r) return;

    // Risk badge
    const badge = document.getElementById("risk-badge");
    if (badge) {
      badge.textContent = r.risk_level;
      badge.className = `badge badge-${r.risk_level.toLowerCase()}`;
    }

    // Summary values
    const setText = (id, val) => {
      const el = document.getElementById(id);
      if (el) el.textContent = val;
    };
    setText("target-ip", r.target_ip);
    setText("affected-count", r.affected_count);
    setText("total-score", r.total_blast_score);
    setText("requires-approval", r.requires_approval ? "YES — Analyst review required" : "No");

    // Score color
    const scoreEl = document.getElementById("total-score");
    if (scoreEl) {
      scoreEl.className = `summary-value ${r.requires_approval ? "danger" : "safe"}`;
    }

    // Approve button state
    const approveBtn = document.getElementById("btn-approve");
    if (approveBtn) approveBtn.disabled = !r.requires_approval;

    // Asset list
    this._renderAssetList();

    // Case ID for approve/abort
    const caseIdEl = document.getElementById("case-id");
    if (caseIdEl && r.case_id) caseIdEl.value = r.case_id;
  }

  _renderAssetList() {
    const list = document.getElementById("asset-list");
    if (!list || !this.report) return;

    const assets = this.report.top_affected || [];
    list.innerHTML = assets.map((a) => `
      <li class="asset-item" data-ip="${a.ip}">
        <div class="asset-ip">${a.ip}</div>
        <div class="asset-hostname">${a.hostname || "—"} · ${a.service || ""}</div>
        <div class="asset-meta">
          <span class="score-pill ${scoreClass(a.blast_score)}">${a.blast_score}</span>
          <span class="hop-badge">${a.hop_distance} hop${a.hop_distance > 1 ? "s" : ""}</span>
        </div>
      </li>
    `).join("");

    // Click handlers
    list.querySelectorAll(".asset-item").forEach((el) => {
      el.addEventListener("click", () => {
        const ip = el.dataset.ip;
        const node = this.nodes.find((n) => n.ip === ip);
        if (node) this._selectNode(node);
      });
    });
  }

  _showLoading(show) {
    const el = document.getElementById("loading-overlay");
    if (el) el.style.display = show ? "flex" : "none";
  }

  _showError(msg) {
    const el = document.getElementById("error-message");
    if (el) {
      el.textContent = msg;
      el.style.display = "flex";
    }
  }
}

// ── Bootstrap ─────────────────────────────────────────────────

let blastGraph = null;

document.addEventListener("DOMContentLoaded", () => {
  blastGraph = new BlastGraph("#graph-svg", "#tooltip");

  // Form submit
  const form = document.getElementById("query-form");
  if (form) {
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      const ip = document.getElementById("input-ip").value.trim();
      const hops = parseInt(document.getElementById("input-hops").value, 10) || 3;
      if (ip) blastGraph.load(ip, hops);
    });
  }

  // Approve button
  const approveBtn = document.getElementById("btn-approve");
  if (approveBtn) {
    approveBtn.addEventListener("click", async () => {
      const caseId = document.getElementById("case-id")?.value || "~0";
      const analyst = document.getElementById("analyst")?.value || "analyst";
      try {
        await BlastAPI.approveAction(caseId, "isolate_host", analyst);
        alert("Containment action approved and logged.");
      } catch (err) {
        alert("Error: " + err.message);
      }
    });
  }

  // Abort button
  const abortBtn = document.getElementById("btn-abort");
  if (abortBtn) {
    abortBtn.addEventListener("click", async () => {
      const caseId = document.getElementById("case-id")?.value || "~0";
      const analyst = document.getElementById("analyst")?.value || "analyst";
      const reason = prompt("Reason for aborting:") || "No reason provided";
      try {
        await BlastAPI.abortAction(caseId, reason, analyst);
        alert("Containment action aborted and logged.");
      } catch (err) {
        alert("Error: " + err.message);
      }
    });
  }

  // Load initial IP from URL params
  const params = new URLSearchParams(window.location.search);
  const initialIp = params.get("ip");
  if (initialIp) {
    const ipInput = document.getElementById("input-ip");
    const hopsInput = document.getElementById("input-hops");
    if (ipInput) ipInput.value = initialIp;
    if (hopsInput) hopsInput.value = params.get("hops") || 3;
    blastGraph.load(initialIp, parseInt(params.get("hops") || 3, 10));
  }
});
