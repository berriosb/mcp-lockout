import fs from "node:fs";
import path from "node:path";
import type { AuditEntry, AuditVerifyResult } from "./hmac-log.js";
import type { LockoutPlan } from "../policy/plan-gate.js";
import type { ToolPinRecord } from "../security/pinning.js";

function esc(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function statusBucket(status: string): string {
  if (status.startsWith("blocked_")) return "blocked";
  if (status === "preflight_locked" || status === "dry_run_native") return "preflight";
  if (status === "approved_execute" || status === "plan_approved" || status === "permissive_execute") {
    return "approved";
  }
  return "read";
}

function statusTone(status: string): string {
  if (status.startsWith("blocked_") || status === "plan_rejected" || status === "upstream_error") {
    return "danger";
  }
  if (status === "preflight_locked" || status === "dry_run_native") return "warn";
  if (status === "approved_execute" || status === "plan_approved") return "ok";
  return "neutral";
}

export interface AuditReportInput {
  generatedAt: string;
  auditPath: string;
  workspaceRoot: string;
  effectiveMode: string;
  verifyResult: AuditVerifyResult;
  entries: readonly AuditEntry[];
  pendingPlans: readonly LockoutPlan[];
  pins: Record<string, Record<string, ToolPinRecord>>;
}

export function renderAuditReportHtml(input: AuditReportInput): string {
  const blockedCount = input.entries.filter((e) => e.status.startsWith("blocked_")).length;
  const preflightCount = input.entries.filter(
    (e) => e.status === "preflight_locked" || e.status === "dry_run_native",
  ).length;
  const approvedCount = input.entries.filter((e) => e.status === "approved_execute").length;
  const totalPins = Object.values(input.pins).reduce((acc, s) => acc + Object.keys(s).length, 0);

  const rowsHtml = input.entries
    .slice()
    .reverse()
    .map((e) => {
      const bucket = statusBucket(e.status);
      const tone = statusTone(e.status);
      const argsJson =
        e.argsRedacted !== undefined ? JSON.stringify(e.argsRedacted, null, 2) : "";
      const searchBlob = `${e.seq} ${e.actor} ${e.client} ${e.server} ${e.tool} ${e.status} ${e.reason ?? ""} ${e.planHash ?? ""}`.toLowerCase();
      return `<tr data-bucket="${bucket}" data-search="${esc(searchBlob)}">
  <td class="mono num">#${e.seq}</td>
  <td class="mono nowrap">${esc(e.ts.replace("T", " ").slice(0, 19))}Z</td>
  <td><div class="strong">${esc(e.server)}.<span class="mono">${esc(e.tool)}</span></div><div class="sub">${esc(e.actor)} · ${esc(e.client)}</div></td>
  <td><span class="mark mark-${tone}">${esc(e.status)}</span></td>
  <td><div class="reason">${esc(e.reason ?? "—")}</div>${
    argsJson
      ? `<details class="args"><summary>Redacted arguments</summary><pre class="mono">${esc(argsJson)}</pre></details>`
      : ""
  }</td>
  <td class="mono hash" title="HMAC-SHA256: ${esc(e.hmac)}">${esc(e.planHash ? e.planHash.slice(0, 12) : "—")}<div class="sub">${esc(e.hmac.slice(0, 12))}…</div></td>
</tr>`;
    })
    .join("\n");

  const pendingHtml =
    input.pendingPlans.length === 0
      ? `<p class="empty">No pending lockout plans awaiting operator release.</p>`
      : input.pendingPlans
          .map(
            (p) => `<div class="plan-row">
  <div><span class="mono strong">${esc(p.shortHash)}</span> · <span class="mark mark-${p.risk === "CRITICAL" || p.risk === "HIGH" ? "danger" : "warn"}">${esc(p.risk)}</span> · <strong>${esc(p.server)}.${esc(p.tool)}</strong><div class="sub">${esc(p.summary)}</div></div>
  <code class="mono cmd">mcp-lockout approve ${esc(p.shortHash)}</code>
</div>`,
          )
          .join("\n");

  const verifyBannerClass = input.verifyResult.valid ? "verify-ok" : "verify-bad";
  const verifyHeadline = input.verifyResult.valid
    ? `HMAC-SHA256 Chain Verified (${input.verifyResult.entries} entries intact)`
    : `HMAC CHAIN TAMPERED at seq #${input.verifyResult.brokenAtSeq ?? "?"}: ${input.verifyResult.reason ?? "integrity check failed"}`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>mcp-lockout — Governance &amp; HMAC Audit Dossier</title>
<style>
  :root {
    --ground: #F4F3EC;
    --paper: #FAF9F4;
    --recessed: #EAE8DC;
    --ink: #16201C;
    --ink-2: #33403A;
    --muted: #58655E;
    --rule: #C8C5B3;
    --masthead: #192823;
    --accent: #9E3818;
    --ok: #0D5C48;
    --warn: #7C4A08;
    --danger: #8F1D1D;
    --sans: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--ground); color: var(--ink); font-family: var(--sans); font-size: 14px; line-height: 1.5; }
  .mono { font-family: var(--mono); font-variant-numeric: tabular-nums; }
  .nowrap { white-space: nowrap; }
  .strong { font-weight: 600; }
  .sub { font-size: 12px; color: var(--muted); margin-top: 2px; }
  header { background: var(--masthead); color: #F4F3EC; padding: 18px 28px; border-bottom: 2px solid var(--accent); display: flex; justify-content: space-between; align-items: baseline; flex-wrap: wrap; gap: 12px; }
  header h1 { margin: 0; font-size: 19px; letter-spacing: -0.01em; }
  header .meta { font-size: 12px; color: #C5CFC9; }
  main { max-width: 1320px; margin: 0 auto; padding: 24px 28px 48px; }
  .verify-banner { padding: 12px 16px; border: 1.5px solid; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; font-weight: 600; }
  .verify-ok { border-color: var(--ok); color: var(--ok); background: var(--paper); }
  .verify-bad { border-color: var(--danger); color: var(--danger); background: #FBEFEF; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); border-top: 1.5px solid var(--ink); border-bottom: 1px solid var(--rule); margin-bottom: 24px; background: var(--paper); }
  .kpi { padding: 14px 16px; border-right: 1px solid var(--rule); }
  .kpi:last-child { border-right: none; }
  .kpi .lbl { font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
  .kpi .val { font-size: 24px; font-weight: 700; margin-top: 4px; }
  .kpi .val.danger { color: var(--danger); }
  .kpi .val.warn { color: var(--warn); }
  .kpi .val.ok { color: var(--ok); }
  section { margin-bottom: 28px; }
  h2 { font-size: 15px; text-transform: uppercase; letter-spacing: 0.05em; margin: 0 0 12px; padding-bottom: 6px; border-bottom: 1.5px solid var(--ink); }
  .plan-row { display: flex; justify-content: space-between; align-items: center; gap: 16px; flex-wrap: wrap; padding: 10px 14px; background: var(--paper); border-bottom: 1px solid var(--rule); }
  .plan-row > div { flex: 1 1 460px; min-width: 0; }
  .cmd { background: var(--recessed); padding: 4px 8px; font-size: 12px; border: 1px solid var(--rule); flex-shrink: 0; white-space: nowrap; }
  .toolbar { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; margin-bottom: 10px; }
  .filters { display: flex; gap: 6px; flex-wrap: wrap; }
  .fbtn { background: transparent; border: 1px solid var(--rule); color: var(--ink-2); padding: 5px 11px; font-size: 12.5px; cursor: pointer; font-weight: 600; }
  .fbtn.active { background: var(--masthead); color: #F4F3EC; border-color: var(--masthead); }
  input[type="search"] { border: 1px solid var(--rule); background: var(--paper); padding: 6px 10px; font-size: 13px; min-width: 240px; color: var(--ink); }
  .table-wrap { overflow-x: auto; background: var(--paper); border-top: 1.5px solid var(--ink); border-bottom: 1px solid var(--rule); }
  table { width: 100%; border-collapse: collapse; text-align: left; }
  th { font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); padding: 10px 12px; border-bottom: 1px solid var(--rule); background: var(--recessed); }
  td { padding: 10px 12px; border-bottom: 1px solid var(--rule); vertical-align: top; }
  .num { color: var(--muted); width: 52px; }
  .mark { display: inline-block; font-family: var(--mono); font-size: 11.5px; font-weight: 700; }
  .mark-ok { color: var(--ok); }
  .mark-warn { color: var(--warn); }
  .mark-danger { color: var(--danger); }
  .mark-neutral { color: var(--muted); }
  .reason { max-width: 440px; color: var(--ink-2); font-size: 13px; }
  .args summary { font-size: 11.5px; color: var(--accent); cursor: pointer; margin-top: 4px; }
  .args pre { margin: 6px 0 0; padding: 8px; background: var(--recessed); font-size: 11.5px; overflow-x: auto; max-width: 440px; }
  .hash { font-size: 12px; }
  .empty { color: var(--muted); font-style: italic; margin: 8px 0; }
  footer { margin-top: 32px; padding-top: 12px; border-top: 1px solid var(--rule); font-size: 12px; color: var(--muted); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; }
</style>
</head>
<body>
<header>
  <div>
    <h1>mcp-lockout · Governance &amp; Audit Dossier</h1>
    <div class="meta">Mode: <span class="mono">${esc(input.effectiveMode)}</span> · Workspace: <span class="mono">${esc(input.workspaceRoot)}</span></div>
  </div>
  <div class="meta mono">Generated ${esc(input.generatedAt)}</div>
</header>
<main>
  <div class="verify-banner ${verifyBannerClass}">
    <span>${esc(verifyHeadline)}</span>
    <span class="mono" style="font-size:12px;">${esc(input.auditPath)}</span>
  </div>

  <div class="kpis">
    <div class="kpi"><div class="lbl">Audited Events</div><div class="val mono">${input.entries.length}</div></div>
    <div class="kpi"><div class="lbl">Blocked Threats</div><div class="val mono danger">${blockedCount}</div></div>
    <div class="kpi"><div class="lbl">Preflight Simulations</div><div class="val mono warn">${preflightCount}</div></div>
    <div class="kpi"><div class="lbl">Human Releases</div><div class="val mono ok">${approvedCount}</div></div>
    <div class="kpi"><div class="lbl">Pending Locks</div><div class="val mono">${input.pendingPlans.length}</div></div>
    <div class="kpi"><div class="lbl">Pinned Tool Schemas</div><div class="val mono">${totalPins}</div></div>
  </div>

  <section>
    <h2>Pending Human Releases</h2>
    ${pendingHtml}
  </section>

  <section>
    <h2>HMAC-Chained Event Ledger</h2>
    <div class="toolbar">
      <div class="filters" role="tablist">
        <button class="fbtn active" data-filter="all" type="button">All (${input.entries.length})</button>
        <button class="fbtn" data-filter="blocked" type="button">Blocked (${blockedCount})</button>
        <button class="fbtn" data-filter="preflight" type="button">Preflight (${preflightCount})</button>
        <button class="fbtn" data-filter="approved" type="button">Approved (${approvedCount})</button>
        <button class="fbtn" data-filter="read" type="button">Read</button>
      </div>
      <input id="q" type="search" placeholder="Filter by tool, actor, client, hash..." aria-label="Filter audit entries">
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>Seq</th><th>Timestamp (UTC)</th><th>Tool · Actor</th><th>Status</th><th>Decision &amp; Arguments</th><th>Plan / HMAC</th></tr>
        </thead>
        <tbody id="rows">
          ${rowsHtml || '<tr><td colspan="6" class="empty">No audit entries recorded yet.</td></tr>'}
        </tbody>
      </table>
    </div>
  </section>

  <footer>
    <span>Generated by <strong>mcp-lockout</strong> — Industrial Lockout/Tagout (LOTO) for AI Agents</span>
    <span>Self-contained offline HTML · Zero external assets</span>
  </footer>
</main>
<script>
  const btns = document.querySelectorAll('.fbtn');
  const q = document.getElementById('q');
  const rows = Array.from(document.querySelectorAll('#rows tr[data-bucket]'));
  let active = 'all';
  function apply() {
    const term = (q.value || '').trim().toLowerCase();
    for (const r of rows) {
      const okBucket = active === 'all' || r.dataset.bucket === active;
      const okSearch = !term || (r.dataset.search || '').includes(term);
      r.style.display = okBucket && okSearch ? '' : 'none';
    }
  }
  btns.forEach(b => b.addEventListener('click', () => {
    btns.forEach(x => x.classList.remove('active'));
    b.classList.add('active');
    active = b.dataset.filter || 'all';
    apply();
  }));
  q.addEventListener('input', apply);
</script>
</body>
</html>
`;
}

export function writeAuditReport(outPath: string, input: AuditReportInput): string {
  const abs = path.resolve(outPath);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, renderAuditReportHtml(input), "utf8");
  return abs;
}
