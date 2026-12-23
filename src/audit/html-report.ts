import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { AuditEntry, AuditVerifyResult, HmacKeySource } from "./hmac-log.js";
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
  hmacKeySource?: HmacKeySource;
  truncatedFromTotal?: number;
  verifyResult: AuditVerifyResult;
  entries: readonly AuditEntry[];
  pendingPlans: readonly LockoutPlan[];
  pins: Record<string, Record<string, ToolPinRecord>>;
}

const INLINE_REPORT_SCRIPT = `
  const btns = Array.from(document.querySelectorAll('.fbtn'));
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
  function selectTab(btn) {
    btns.forEach(x => {
      const isSelected = x === btn;
      x.classList.toggle('active', isSelected);
      x.setAttribute('aria-selected', isSelected ? 'true' : 'false');
    });
    active = btn.dataset.filter || 'all';
    apply();
  }
  btns.forEach((b, idx) => {
    b.addEventListener('click', () => selectTab(b));
    b.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowRight') {
        const next = btns[(idx + 1) % btns.length];
        next.focus();
        selectTab(next);
      } else if (e.key === 'ArrowLeft') {
        const prev = btns[(idx - 1 + btns.length) % btns.length];
        prev.focus();
        selectTab(prev);
      }
    });
  });
  q.addEventListener('input', apply);
`;

const INLINE_SCRIPT_CSP_HASH = createHash("sha256")
  .update(INLINE_REPORT_SCRIPT, "utf8")
  .digest("base64");

export function renderAuditReportHtml(input: AuditReportInput): string {
  const totals = input.verifyResult.totals;
  const totalCount = totals ? totals.total : input.entries.length;
  const blockedCount = totals
    ? totals.blocked
    : input.entries.filter((e) => e.status.startsWith("blocked_")).length;
  const preflightCount = totals
    ? totals.preflight
    : input.entries.filter(
        (e) => e.status === "preflight_locked" || e.status === "dry_run_native",
      ).length;
  const approvedCount = totals
    ? totals.approved
    : input.entries.filter((e) => e.status === "approved_execute").length;
  const readCount = totals
    ? totals.read
    : input.entries.filter((e) => statusBucket(e.status) === "read").length;

  const pinEntries: Array<{ server: string; tool: string; record: ToolPinRecord }> = [];
  for (const [server, tools] of Object.entries(input.pins)) {
    for (const [tool, record] of Object.entries(tools)) {
      pinEntries.push({ server, tool, record });
    }
  }
  const totalPins = pinEntries.length;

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
  <td><div class="strong">${esc(e.server)}.<span class="mono">${esc(e.tool)}</span></div><div class="sub">${esc(e.actor)} · ${esc(e.client)}${e.traceparent ? ` · trace ${esc(e.traceparent.split("-")[1]?.slice(0, 8) ?? e.traceparent.slice(0, 8))}` : ""}</div></td>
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

  const pinsRowsHtml = pinEntries
    .map(
      (p) => `<tr>
  <td class="strong">${esc(p.server)}</td>
  <td class="mono">${esc(p.tool)}</td>
  <td class="mono hash" title="SHA-256: ${esc(p.record.sha256)}">${esc(p.record.sha256.slice(0, 16))}…</td>
  <td class="mono nowrap">${esc(p.record.pinnedAt.replace("T", " ").slice(0, 19))}Z</td>
</tr>`,
    )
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

  const keySourceBadge = input.hmacKeySource
    ? `<span class="key-badge mono ${input.hmacKeySource === "env" ? "key-env" : "key-file"}">key: ${esc(input.hmacKeySource)}</span>`
    : "";

  const truncationNotice =
    input.truncatedFromTotal && input.truncatedFromTotal > input.entries.length
      ? `<div class="trunc-notice">Showing latest <strong>${input.entries.length}</strong> of <strong>${input.truncatedFromTotal}</strong> total signed entries (full chain verified above).</div>`
      : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-${INLINE_SCRIPT_CSP_HASH}'; base-uri 'none'; form-action 'none';">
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
  .sub { font-size: 12px; color: var(--muted); margin-top: 2px; overflow-wrap: anywhere; }
  header { background: var(--masthead); color: #F4F3EC; padding: 18px 28px; border-bottom: 2px solid var(--accent); display: flex; justify-content: space-between; align-items: baseline; flex-wrap: wrap; gap: 10px; }
  header h1 { margin: 0; font-size: 19px; letter-spacing: -0.01em; }
  header .meta { font-size: 12px; color: #C5CFC9; overflow-wrap: anywhere; }
  main { max-width: 1320px; margin: 0 auto; padding: 22px 28px 48px; }
  .verify-banner { padding: 12px 16px; border: 1.5px solid; margin-bottom: 18px; display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; font-weight: 600; }
  .verify-ok { border-color: var(--ok); color: var(--ok); background: var(--paper); }
  .verify-bad { border-color: var(--danger); color: var(--danger); background: #FBEFEF; }
  .verify-meta { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; font-size: 12px; font-weight: 500; min-width: 0; }
  .audit-path { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 380px; }
  .key-badge { border: 1px solid currentColor; padding: 1px 7px; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; }
  .key-env { color: var(--ok); }
  .key-file { color: var(--warn); }
  .trunc-notice { background: #FBF4E6; border: 1px solid var(--warn); color: var(--warn); padding: 8px 12px; font-size: 12.5px; margin-bottom: 12px; }
  .kpis { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); border-top: 1.5px solid var(--ink); border-bottom: 1px solid var(--rule); margin-bottom: 22px; background: var(--paper); }
  .kpi { padding: 13px 14px; border-right: 1px solid var(--rule); min-width: 0; }
  .kpi:last-child { border-right: none; }
  .kpi .lbl { font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
  .kpi .val { font-size: 24px; font-weight: 700; margin-top: 4px; }
  .kpi .val.danger { color: var(--danger); }
  .kpi .val.warn { color: var(--warn); }
  .kpi .val.ok { color: var(--ok); }
  section { margin-bottom: 26px; }
  h2 { font-size: 14px; text-transform: uppercase; letter-spacing: 0.05em; margin: 0 0 10px; padding-bottom: 6px; border-bottom: 1.5px solid var(--ink); }
  .plan-row { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; padding: 10px 14px; background: var(--paper); border-bottom: 1px solid var(--rule); }
  .plan-row > div { flex: 1 1 260px; min-width: 0; overflow-wrap: anywhere; }
  .cmd { background: var(--recessed); padding: 4px 8px; font-size: 12px; border: 1px solid var(--rule); flex-shrink: 0; white-space: nowrap; }
  .toolbar { display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 10px; }
  .filters { display: flex; gap: 6px; flex-wrap: wrap; }
  .fbtn { background: transparent; border: 1px solid var(--rule); color: var(--ink-2); padding: 5px 11px; font-size: 12.5px; cursor: pointer; font-weight: 600; }
  .fbtn:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
  .fbtn.active { background: var(--masthead); color: #F4F3EC; border-color: var(--masthead); }
  input[type="search"] { border: 1px solid var(--rule); background: var(--paper); padding: 6px 10px; font-size: 13px; min-width: 240px; color: var(--ink); }
  .table-wrap { overflow-x: auto; background: var(--paper); border-top: 1.5px solid var(--ink); border-bottom: 1px solid var(--rule); }
  table { width: 100%; border-collapse: collapse; text-align: left; }
  th { font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); padding: 9px 12px; border-bottom: 1px solid var(--rule); background: var(--recessed); }
  td { padding: 9px 12px; border-bottom: 1px solid var(--rule); vertical-align: top; }
  .num { color: var(--muted); width: 52px; }
  .mark { display: inline-block; font-family: var(--mono); font-size: 11.5px; font-weight: 700; }
  .mark-ok { color: var(--ok); }
  .mark-warn { color: var(--warn); }
  .mark-danger { color: var(--danger); }
  .mark-neutral { color: var(--muted); }
  .reason { max-width: 440px; color: var(--ink-2); font-size: 13px; overflow-wrap: anywhere; }
  .args summary { font-size: 11.5px; color: var(--accent); cursor: pointer; margin-top: 4px; }
  .args pre { margin: 6px 0 0; padding: 8px; background: var(--recessed); font-size: 11.5px; overflow-x: auto; max-width: 440px; }
  .hash { font-size: 12px; }
  .empty { color: var(--muted); font-style: italic; margin: 6px 0; }
  footer { margin-top: 28px; padding-top: 12px; border-top: 1px solid var(--rule); font-size: 12px; color: var(--muted); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; }
  @media (max-width: 900px) {
    .kpis { grid-template-columns: repeat(3, minmax(0, 1fr)); }
    .kpi:nth-child(3) { border-right: none; }
    .kpi:nth-child(-n+3) { border-bottom: 1px solid var(--rule); }
  }
  @media (max-width: 640px) {
    body { font-size: 13px; }
    header { padding: 12px 14px; gap: 4px; }
    header h1 { font-size: 16px; }
    header .meta { font-size: 11px; }
    main { padding: 12px 14px 32px; }
    .verify-banner { padding: 9px 11px; margin-bottom: 12px; font-size: 12.5px; gap: 6px; }
    .audit-path { max-width: 190px; }
    .kpis { margin-bottom: 14px; }
    .kpi { padding: 8px 9px; }
    .kpi .lbl { font-size: 9.5px; letter-spacing: 0.04em; }
    .kpi .val { font-size: 19px; margin-top: 2px; }
    section { margin-bottom: 16px; }
    h2 { font-size: 12.5px; margin-bottom: 8px; padding-bottom: 4px; }
    .plan-row { padding: 8px 10px; gap: 6px; }
    .cmd { font-size: 11px; padding: 3px 6px; }
    .toolbar { gap: 6px; margin-bottom: 8px; }
    .filters { gap: 4px; }
    .fbtn { padding: 4px 6.5px; font-size: 11px; }
    input[type="search"] { width: 100%; min-width: 0; font-size: 12.5px; padding: 5px 8px; }
    th, td { padding: 7px 8px; font-size: 12px; }
    .table-wrap table { min-width: 760px; }
    .pins-wrap table { min-width: 480px; }
    .reason { max-width: 340px; font-size: 12px; }
  }
  @media print {
    body { background: #fff; color: #000; }
    header { background: #fff; color: #000; border-bottom: 2px solid #000; padding: 10px 0; }
    header .meta { color: #333; }
    main { max-width: none; padding: 12px 0; }
    .toolbar { display: none; }
    .table-wrap { overflow: visible; }
    tr { break-inside: avoid; }
    .verify-ok, .verify-bad, .kpis, th { background: #fff; }
  }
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
    <span class="verify-meta">${keySourceBadge}<span class="mono audit-path" title="${esc(input.auditPath)}">${esc(input.auditPath)}</span></span>
  </div>

  <div class="kpis">
    <div class="kpi"><div class="lbl">Audited Events</div><div class="val mono">${totalCount}</div></div>
    <div class="kpi"><div class="lbl">Blocked Threats</div><div class="val mono danger">${blockedCount}</div></div>
    <div class="kpi"><div class="lbl">Preflight Sims</div><div class="val mono warn">${preflightCount}</div></div>
    <div class="kpi"><div class="lbl">Human Releases</div><div class="val mono ok">${approvedCount}</div></div>
    <div class="kpi"><div class="lbl">Pending Locks</div><div class="val mono">${input.pendingPlans.length}</div></div>
    <div class="kpi"><div class="lbl">Pinned Schemas</div><div class="val mono">${totalPins}</div></div>
  </div>

  <section>
    <h2>Pending Human Releases</h2>
    ${pendingHtml}
  </section>

  <section>
    <h2>HMAC-Chained Event Ledger</h2>
    ${truncationNotice}
    <div class="toolbar">
      <div class="filters" role="tablist" aria-label="Filter audit events by status">
        <button class="fbtn active" role="tab" aria-selected="true" aria-controls="ledger-panel" data-filter="all" type="button">All (${totalCount})</button>
        <button class="fbtn" role="tab" aria-selected="false" aria-controls="ledger-panel" data-filter="blocked" type="button">Blocked (${blockedCount})</button>
        <button class="fbtn" role="tab" aria-selected="false" aria-controls="ledger-panel" data-filter="preflight" type="button">Preflight (${preflightCount})</button>
        <button class="fbtn" role="tab" aria-selected="false" aria-controls="ledger-panel" data-filter="approved" type="button">Approved (${approvedCount})</button>
        <button class="fbtn" role="tab" aria-selected="false" aria-controls="ledger-panel" data-filter="read" type="button">Read (${readCount})</button>
      </div>
      <input id="q" type="search" placeholder="Filter by tool, actor, client, hash..." aria-label="Filter audit entries">
    </div>
    <div id="ledger-panel" role="tabpanel" class="table-wrap">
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

  <section>
    <h2>Pinned Tool Schemas (Rug-Pull Baseline)</h2>
    <div class="table-wrap pins-wrap">
      <table>
        <thead>
          <tr><th>Server</th><th>Tool</th><th>SHA-256 Fingerprint</th><th>Pinned At (UTC)</th></tr>
        </thead>
        <tbody>
          ${pinsRowsHtml || '<tr><td colspan="4" class="empty">No tool schemas pinned yet.</td></tr>'}
        </tbody>
      </table>
    </div>
  </section>

  <footer>
    <span>Generated by <strong>mcp-lockout</strong> — Industrial Lockout/Tagout (LOTO) for AI Agents</span>
    <span>Self-contained offline HTML · Zero external assets</span>
  </footer>
</main>
<script>${INLINE_REPORT_SCRIPT}</script>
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
