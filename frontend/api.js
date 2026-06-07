/**
 * API client — calls to middleware REST endpoints.
 *
 * Base URL defaults to localhost:5050 (the Flask middleware).
 * Override by setting window.BLAST_API_BASE before loading graph.js.
 */

const API_BASE = (window.BLAST_API_BASE || "http://localhost:5050").replace(/\/$/, "");

/**
 * Fetch blast radius data for a target IP.
 * @param {string} ip   - Target IP address
 * @param {number} hops - Max traversal depth (1-4)
 * @returns {Promise<Object>} Blast radius report
 */
async function fetchBlastRadius(ip, hops = 3) {
  const url = `${API_BASE}/blast-radius?ip=${encodeURIComponent(ip)}&hops=${hops}`;
  const resp = await fetch(url);
  if (!resp.ok) {
    const err = await resp.json().catch(() => ({ error: resp.statusText }));
    throw new Error(err.error || `HTTP ${resp.status}`);
  }
  return resp.json();
}

/**
 * Approve a containment action.
 * @param {string} caseId  - TheHive case ID
 * @param {string} action  - Action type (e.g. "isolate_host")
 * @param {string} analyst - Analyst username
 * @returns {Promise<Object>} Approval confirmation
 */
async function approveAction(caseId, action = "isolate_host", analyst = "analyst") {
  const resp = await fetch(`${API_BASE}/approve`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ case_id: caseId, action, analyst }),
  });
  if (!resp.ok) {
    const err = await resp.json().catch(() => ({ error: resp.statusText }));
    throw new Error(err.error || `HTTP ${resp.status}`);
  }
  return resp.json();
}

/**
 * Abort a containment action.
 * @param {string} caseId  - TheHive case ID
 * @param {string} reason  - Reason for aborting
 * @param {string} analyst - Analyst username
 * @returns {Promise<Object>} Abort confirmation
 */
async function abortAction(caseId, reason = "No reason provided", analyst = "analyst") {
  const resp = await fetch(`${API_BASE}/abort`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ case_id: caseId, reason, analyst }),
  });
  if (!resp.ok) {
    const err = await resp.json().catch(() => ({ error: resp.statusText }));
    throw new Error(err.error || `HTTP ${resp.status}`);
  }
  return resp.json();
}

/**
 * Check middleware health.
 * @returns {Promise<Object>} Health status
 */
async function checkHealth() {
  try {
    const resp = await fetch(`${API_BASE}/health`);
    return resp.json();
  } catch {
    return { status: "unreachable", database: false };
  }
}

// Export for use in graph.js
window.BlastAPI = {
  fetchBlastRadius,
  approveAction,
  abortAction,
  checkHealth,
};
