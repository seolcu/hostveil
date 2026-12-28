"use strict";

// Drop the access token out of the address bar, where it would end up in the
// history, in bookmarks and in screenshots. The server swapped it for a session
// cookie on the first request, and every fetch below uses the cookie.
(function stripToken() {
  if (!location.search) return;
  const q = new URLSearchParams(location.search);
  if (!q.has("t")) return;
  q.delete("t");
  const rest = q.toString();
  history.replaceState(null, "", location.pathname + (rest ? "?" + rest : "") + location.hash);
})();

// The enum tables, generated from internal/model and served by /model.js. Read
// them through the accessors below, so a value the page does not know still
// renders as something readable.
const M = window.HOSTVEIL_MODEL || {};
const SRC = M.domains || {};
const SEV = M.severities || {};
const REM = M.remediations || {};
const SCAN = M.scanStates || {};
const BANDS = M.bands || [];

// ── language ───────────────────────────────────────────────────────────
// English stays where it is written (this file, and the Go code that builds
// findings and fixes), and a catalog per language maps it:
//
//   messages  text this file writes, for t(). A {name} is filled from vars.
//   server    text the server sends, for tr(). A {name} in a key matches any
//             run of text, so "Set X for {svc}" covers every service.
//   findings  finding ID → {title, description, how_to_fix}.
//
// The two text tables are separate because a t() key such as "{n} new" would
// match far too much server text. Anything missing renders in English;
// internal/docs/i18n_test.go checks the coverage.
const LANGS = [{ id: "en", name: "English" }, { id: "ko", name: "한국어" }];
const CAT = { messages: {}, server: {}, findings: {} };
let LANG = pickLang();
let PATTERNS = [];

function pickLang() {
  let saved = null;
  try { saved = localStorage.getItem("hostveil.lang"); } catch (e) { /* private mode */ }
  if (LANGS.some((l) => l.id === saved)) return saved;
  const wanted = (navigator.languages || [navigator.language || ""]).map((l) => String(l).slice(0, 2));
  return wanted.find((l) => LANGS.some((x) => x.id === l)) || "en";
}

async function loadCatalog() {
  if (LANG !== "en") {
    try {
      Object.assign(CAT, await api(`/i18n/${LANG}.json`));
    } catch (e) {
      LANG = "en";
    }
  }
  // Most literal text first, so a specific key wins over a general one
  // that would also match.
  const literal = (k) => k.replace(/\{\w+\}/g, "").length;
  PATTERNS = Object.entries(CAT.server)
    .filter(([k, v]) => k.includes("{") && v)
    .sort(([a], [b]) => literal(b) - literal(a))
    .map(([k, v]) => ({ re: patternFor(k), out: v }));
  document.documentElement.lang = LANG;
  translateStatic();
}

// patternFor turns a catalog key into a whole-string match, with each {name}
// as a capture.
function patternFor(key) {
  const src = key.split(/(\{\w+\})/).map((part) => {
    const m = /^\{(\w+)\}$/.exec(part);
    return m ? `(?<${m[1]}>.+?)` : part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }).join("");
  return new RegExp("^" + src + "$", "s");
}

function fill(s, vars) {
  return josa(s.replace(/\{(\w+)\}/g, (m, k) => (vars && k in vars ? String(vars[k]) : m)));
}

// josa settles a Korean particle written both ways, "{svc}을(를)", from the
// sound of the word before it. A Hangul syllable has a final consonant when
// (code - 0xAC00) % 28 is not 0, and "(으)로" also takes the short form after a
// final ㄹ (index 8). Latin letters and digits are read as a Korean speaker says
// them: "html" ends in 엘, so 을.
const FINAL_LATIN = new Set(["l", "m", "n", "r"]); // 엘 엠 엔 알
const FINAL_DIGIT = new Set(["0", "1", "3", "6", "7", "8"]); // 영 일 삼 육 칠 팔
function finalOf(word) {
  const c = [...word.replace(/[\s'"`)\]}>.,:;!?]+$/u, "")].pop();
  if (!c) return null;
  const code = c.charCodeAt(0);
  if (code >= 0xac00 && code <= 0xd7a3) {
    const jong = (code - 0xac00) % 28;
    return { has: jong !== 0, rieul: jong === 8 };
  }
  const lower = c.toLowerCase();
  if (/[a-z]/.test(lower)) return { has: FINAL_LATIN.has(lower), rieul: lower === "l" || lower === "r" };
  if (/[0-9]/.test(lower)) return { has: FINAL_DIGIT.has(lower), rieul: lower === "1" || lower === "7" || lower === "8" };
  return null;
}
const JOSA = [
  ["을(를)", "을", "를"], ["를(을)", "을", "를"], ["이(가)", "이", "가"], ["가(이)", "이", "가"],
  ["은(는)", "은", "는"], ["는(은)", "은", "는"], ["과(와)", "과", "와"], ["와(과)", "과", "와"],
];
function josa(s) {
  if (LANG !== "ko" || !/[(]/.test(s)) return s;
  for (const [both, withFinal, without] of JOSA) {
    let at = s.indexOf(both);
    while (at > 0) {
      const f = finalOf(s.slice(0, at));
      const pick = f === null ? both : (f.has ? withFinal : without);
      s = s.slice(0, at) + pick + s.slice(at + both.length);
      at = s.indexOf(both, at + pick.length);
    }
  }
  return s.replace(/\(으\)로/g, (m, at) => {
    const f = finalOf(s.slice(0, at));
    return f === null ? m : (f.has && !f.rieul ? "으로" : "로");
  });
}

// t is for text this file writes. The key is the English.
function t(key, vars) {
  const s = CAT.messages[key];
  return fill(s === undefined || s === "" ? key : s, vars);
}

// tr is for text the server sent: a label, a fix's benefit, a reason.
function tr(s) {
  if (!s || LANG === "en") return s;
  const hit = CAT.server[s];
  if (hit) return josa(hit);
  for (const p of PATTERNS) {
    const m = p.re.exec(s);
    if (m) return fill(p.out, m.groups);
  }
  return s;
}

// ft is a finding's own text in the reader's language, or in English.
function ft(f, field) {
  const e = CAT.findings[f.id];
  return josa((e && e[field]) || f[field]);
}
function translated(f) { return LANG !== "en" && !!CAT.findings[f.id]; }

// translateStatic covers index.html: data-i18n marks an element whose text is
// the key, and data-i18n-aria one whose aria-label is.
function translateStatic() {
  document.querySelectorAll("[data-i18n]").forEach((n) => {
    if (!n.dataset.en) n.dataset.en = n.textContent.trim();
    n.textContent = t(n.dataset.en);
  });
  document.querySelectorAll("[data-i18n-aria]").forEach((n) => {
    if (!n.dataset.enAria) n.dataset.enAria = n.getAttribute("aria-label") || "";
    n.setAttribute("aria-label", t(n.dataset.enAria));
  });
}

function initLangPicker() {
  const sel = document.getElementById("lang");
  if (!sel) return;
  sel.replaceChildren(...LANGS.map((l) => {
    const o = el("option", { value: l.id }, l.name);
    if (l.id === LANG) o.selected = true;
    return o;
  }));
  sel.onchange = () => {
    try { localStorage.setItem("hostveil.lang", sel.value); } catch (e) { /* private mode */ }
    location.reload();
  };
}

function srcLabel(s) { return tr((SRC[s] && SRC[s].label) || String(s)); }

// Enum values are names, and sorting by name is not an order anyone wants, so
// rank is the row's position in the model's table.
function rank(table, key) { return (table[key] && table[key].rank) ?? 1e9; }
function byRank(table) { return (a, b) => rank(table, a) - rank(table, b); }

let report = null;
// The report is refetched after every fix; the trend moves only with a scan.
let trend = null;
let selected = null; // {id, service}; the inspected finding (single-select)
let detailSeq = 0; // monotonic view counter; stale async detail loads bail out

// Filter + multi-select + sort state.
const filters = { sev: new Set(), domain: new Set(), fixable: false };
const marked = new Set(); // keys of findings picked for a batch fix
let sortBy = "severity"; // "severity" | "domain" | "remediation"; see #sort

// Comparators for the findings list, in the order the model declares.
const sortComparators = {
  // Severity, then what can be done about it (model.SortFindings).
  severity: (a, b) => rank(SEV, a.severity) - rank(SEV, b.severity) ||
    ((REM[a.remediation] || {}).action ?? 9) - ((REM[b.remediation] || {}).action ?? 9),
  domain: (a, b) => rank(SRC, a.source) - rank(SRC, b.source),
  remediation: (a, b) => rank(REM, a.remediation) - rank(REM, b.remediation),
};

function fkey(f) { return f.id + "|" + (f.service || ""); }

async function api(path, opts) {
  const res = await fetch(path, opts);
  if (!res.ok) {
    // A declined rollback answers 409, which the caller turns into a question.
    const err = new Error(tr((await res.text()).trim()) || res.statusText);
    err.status = res.status;
    throw err;
  }
  const ct = res.headers.get("content-type") || "";
  return ct.includes("json") ? res.json() : res.text();
}

function el(tag, attrs = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") e.className = v;
    else if (k === "onclick") e.onclick = v;
    else e.setAttribute(k, v);
  }
  for (const kid of kids) if (kid) e.append(kid);
  return e;
}

// sevName is also the CSS class for a finding's gutter and its severity chip.
function sevName(f) { return (SEV[f.severity] && SEV[f.severity].name) || "unknown"; }

function sevAbbr(f) { return (SEV[f.severity] && SEV[f.severity].abbr) || "?"; }
// Severity and remediation names are labels, never translated (AGENTS.md,
// "Terms"), so neither goes through tr().
function remLabel(r) { return (REM[r] && REM[r].label) || tr("Unclassified"); }
function isFixable(f) { return !!(REM[f.remediation] && REM[f.remediation].fixable); }
// isAuto asks whether "fix all safe" would apply this row now. A pending row's
// fix is already applied, so it answers false.
function isAuto(f) { return !f.fixed && !!(REM[f.remediation] && REM[f.remediation].auto); }
// active is model.Finding.Active. A pending finding is still charged in the
// score, so its row stays on the page.
function active(findings) { return (findings || []).filter((x) => !x.fixed || x.pending); }
function isPending(f) { return !!f.pending; }

// A degraded domain is not complete: it cannot vouch for what it did not see.
function scanComplete(state) { return !!(SCAN[state] && SCAN[state].complete); }

// The score's health band. BANDS is ordered best first, as in model.BandFor.
function bandFor(v) { return BANDS.find((b) => v >= b.min) || { cls: "b-na", verdict: "unscored" }; }
// afterFixesNote returns the headroom cell as a list of zero or one. As in
// model.ScoreAxis.Headroom, there is none on an N/A axis or when the figure
// equals the score.
function afterFixesNote(applicable, score, after, render) {
  if (applicable === false || typeof after !== "number" || after <= score) return [];
  return [render(after)];
}

// The axis's score as every interface writes it, the same three cases as
// model.ScoreAxis.ValueText. internal/docs/afterfixes_test.go compares the two
// by reading this file. "~" marks a score from partial coverage.
function axisValueText(ax) {
  if (!ax.applicable) return "N/A";
  return ax.degraded ? `${ax.score}~` : String(ax.score);
}

function band(v) { return bandFor(v).cls; }

// verdictHeading names the score's band for the overview's heading.
function verdictHeading(v) {
  return {
    "in good shape": t("In good shape"),
    middling: t("Middling"),
    exposed: t("Exposed"),
    "wide open": t("Wide open"),
  }[bandFor(v).verdict] || tr(bandFor(v).verdict);
}

// meter draws pct, and where the safe fixes would take it (after) as a fainter
// run of the same bar.
function meter(pct, bandClass, after) {
  const m = el("div", { class: "meter " + bandClass });
  m.style.setProperty("--w", Math.max(0, Math.min(100, pct)) + "%");
  if (typeof after === "number" && after > pct) m.style.setProperty("--a", Math.min(100, after) + "%");
  return m;
}

// sevWord is a severity's short uppercase label, never translated.
function sevWord(sev) { return (sev.abbr || sev.name).toUpperCase(); }

// ── filtering ──────────────────────────────────────────────────────────
function applyFilters(items) {
  return items.filter((f) => {
    if (filters.sev.size && !filters.sev.has(f.severity)) return false;
    if (filters.domain.size && !filters.domain.has(f.source)) return false;
    if (filters.fixable && !isFixable(f)) return false;
    return true;
  });
}

function filterActive() {
  return filters.sev.size || filters.domain.size || filters.fixable;
}

function chip(label, on, onclick, sevClass) {
  const attrs = { class: "chip" + (on ? " on" : "") + (sevClass ? " " + sevClass : ""), onclick };
  if (on !== null) attrs["aria-pressed"] = String(!!on);
  return el("button", attrs, label);
}

function renderFilterbar(all) {
  const bar = document.getElementById("filterbar");
  const kids = [];

  // Severity chips with a count, for the levels present, in the model's order.
  const sevCounts = {};
  all.forEach((f) => { if (SEV[f.severity]) sevCounts[f.severity] = (sevCounts[f.severity] || 0) + 1; });
  for (const [key, sev] of Object.entries(SEV)) {
    const n = sevCounts[key] || 0;
    if (!n) continue;
    kids.push(chip(`${sevWord(sev)} ${n}`, filters.sev.has(key), () => {
      filters.sev.has(key) ? filters.sev.delete(key) : filters.sev.add(key);
      render();
    }, "c-" + sev.abbr));
  }

  // A chip for every domain in the report.
  const domains = [...new Set(all.map((f) => f.source))].sort(byRank(SRC));
  domains.forEach((s) => {
    kids.push(chip(srcLabel(s), filters.domain.has(s), () => {
      filters.domain.has(s) ? filters.domain.delete(s) : filters.domain.add(s);
      render();
    }));
  });

  kids.push(chip(t("Fixable"), filters.fixable, () => { filters.fixable = !filters.fixable; render(); }));
  if (filterActive()) {
    kids.push(chip(t("Clear"), null, () => {
      filters.sev.clear(); filters.domain.clear(); filters.fixable = false; render();
    }));
  }
  bar.replaceChildren(...kids);
}

// ── multi-select ───────────────────────────────────────────────────────
function checkbox(f) {
  const box = Object.assign(document.createElement("input"), { type: "checkbox", checked: marked.has(fkey(f)) });
  box.className = "pick";
  const target = f.service ? `${ft(f, "title")} (${f.service})` : ft(f, "title");
  box.setAttribute("aria-label", t("Select {title} to fix together", { title: target }));
  box.onclick = (e) => e.stopPropagation();
  box.onchange = () => {
    box.checked ? marked.add(fkey(f)) : marked.delete(fkey(f));
    renderBatchbar();
  };
  return box;
}

function renderBatchbar() {
  const bar = document.getElementById("batchbar");
  if (marked.size === 0) { bar.hidden = true; bar.replaceChildren(); return; }
  bar.hidden = false;
  bar.replaceChildren(
    el("button", { class: "primary", onclick: applyBatch }, t("Fix selected ({n})", { n: marked.size })),
    el("button", { onclick: selectAllAuto }, t("Select all Auto")),
    el("button", { onclick: clearMarked }, t("Clear"))
  );
}

function selectAllAuto() {
  if (!report) return;
  applyFilters(active(report.findings)).forEach((f) => { if (isAuto(f)) marked.add(fkey(f)); });
  render();
}

function clearMarked() { marked.clear(); render(); }

function applyBatch() {
  if (!report) return;
  const findings = active(report.findings)
    .filter((f) => marked.has(fkey(f)))
    .map((f) => ({ id: f.id, service: f.service || "", title: ft(f, "title") }));
  return applyMany(findings, t("Fixing"));
}

// applyMany shows a progress modal while it applies `findings` one by one
// through /api/fix/one. The single-fix endpoint would re-run each finding's
// domain checker, which is slow for compose and cve.
async function applyMany(findings, verb) {
  if (!findings.length) return;
  const body = el("div", {}, el("p", {}, t("{verb} {i} of {n}…", { verb, i: 1, n: findings.length })));
  openModal(el("div", {}, el("h3", {}, verb + "…"), body), { blocking: true });

  let applied = 0, skipped = 0;
  const failures = [];
  for (let i = 0; i < findings.length; i++) {
    const f = findings[i];
    body.replaceChildren(el("p", {}, t("{verb} {i} of {n}: {title}", { verb, i: i + 1, n: findings.length, title: f.title || f.id })));
    try {
      const o = await api("/api/fix/one", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id: f.id, service: f.service || "" }),
      });
      o.skipped ? skipped++ : applied++;
    } catch (e) {
      failures.push((f.title || f.id) + ": " + e.message);
    }
  }

  document.getElementById("modal").removeAttribute("data-busy");
  marked.clear();
  const overall = () => (report && report.score && report.score.applicable !== false ? report.score.overall : null);
  const before = overall();
  await refresh();
  const after = overall();
  const heading = document.querySelector("#modal h3");
  if (heading) heading.textContent = t("Done fixing");
  const done = el("button", {}, t("Done"));
  done.onclick = closeModal;
  const lines = [el("p", {}, t("Applied {applied} · skipped {skipped} · failed {failed}.", { applied, skipped, failed: failures.length }))];
  for (const f of failures) lines.push(el("p", { class: "meta" }, f));
  if (before !== null && after !== null) lines.push(el("p", {}, t("Score: {from} to {to}", { from: before, to: after })));
  const actions = el("div", { class: "row" }, done);
  const plan = await api("/api/activation").catch(() => null);
  if (plan && plan.fixes > 0) {
    lines.push(el("p", { class: "muted" }, t("{n} of these are in compose files and take effect when their containers are recreated: {services}.",
      { n: plan.fixes, services: plan.services.join(", ") })));
    const go = el("button", { class: "primary" }, t("Recreate now"));
    go.onclick = () => activate(body, heading, done);
    actions.replaceChildren(go, done);
  } else {
    done.className = "primary";
  }
  body.replaceChildren(...lines, actions);
}

async function activate(body, heading, done) {
  document.getElementById("modal").setAttribute("data-busy", "");
  if (heading) heading.textContent = t("Recreating…");
  body.replaceChildren(el("p", {}, t("Recreating…")));
  let res = null, err = null;
  try {
    res = await api("/api/activate", { method: "POST" });
  } catch (e) {
    err = e;
  }
  document.getElementById("modal").removeAttribute("data-busy");
  await refresh();
  if (heading) heading.textContent = t("Done fixing");
  done.className = "primary";
  const failed = res && res.failed ? Object.keys(res.failed).length : 0;
  if (err || failed) {
    body.replaceChildren(
      el("p", { class: "error" }, t("Recreate failed: {err}", { err: err ? err.message : Object.values(res.failed).join("; ") })),
      el("div", { class: "row" }, done));
    return;
  }
  // Recreated containers close ports that other domains reported (see
  // core.linkConsequences), and only a rescan confirms it.
  closeModal();
  rescanBtn.click();
}

// renderDelta summarises what moved since the previous scan, and is hidden when
// nothing did.
function renderDelta() {
  const box = document.getElementById("delta");
  const d = report.delta || {};
  const resolved = (d.resolved || []).length;
  const added = (d.new || []).length;
  const changed = (d.changed || []).length;
  if (!resolved && !added && !changed) {
    box.hidden = true;
    box.replaceChildren();
    return;
  }
  const parts = [el("span", { class: "delta-label" }, t("Since last scan"))];
  if (resolved) parts.push(el("span", { class: "delta-good" }, "✓ " + t("{n} resolved", { n: resolved })));
  if (added) parts.push(el("span", { class: "delta-new" }, "+ " + t("{n} new", { n: added })));
  if (changed) parts.push(el("span", { class: "delta-chg" }, "~ " + t("{n} changed", { n: changed })));
  box.hidden = false;
  box.replaceChildren(...parts);
}

// renderTrend draws the score of every retained scan beside the delta. The
// glyphs come from the server (model.Sparkline). One scan is not a trend, so it
// draws nothing.
function renderTrend() {
  const box = document.getElementById("trend");
  const pts = (trend && trend.points) || [];
  if (pts.length < 2) { box.hidden = true; box.replaceChildren(); return; }

  const score = (p) => (p.applicable ? String(p.overall) : "N/A");
  const last = pts[pts.length - 1];
  const spark = el("span", { class: "spark " + (last.applicable ? band(last.overall) : "b-na") },
    trend.sparkline);
  spark.title = pts.map((p) => new Date(p.at).toLocaleString() + "  " + score(p)).join("\n");

  box.hidden = false;
  box.replaceChildren(
    el("span", { class: "delta-label" }, t("Score over {n} scans", { n: pts.length })),
    el("span", { class: "spark-end" }, score(pts[0])),
    spark,
    el("span", { class: "spark-end" }, score(last)));
}

// incompleteDomains is model.Report.IncompleteDomains. It gates the coverage
// notice and whether the findings list may call the host clean.
function incompleteDomains() {
  return (report.domains || []).filter((d) => !scanComplete(d.state) && !isAbsent(d));
}

// isAbsent is model.DomainResult.Absent: a domain for another kind of host
// (Proxmox, Kubernetes), left out of the notices and the rail.
function isAbsent(d) {
  return !!(d && SRC[d.source] && SRC[d.source].presence && SCAN[d.state] && SCAN[d.state].name === "skipped");
}

function presentAxes() {
  const absent = new Set((report.domains || []).filter(isAbsent).map((d) => d.source));
  return (report.score.axes || []).filter((ax) => !absent.has(ax.source));
}

function renderDomainNotice() {
  const box = document.getElementById("domains");
  const bad = incompleteDomains();
  if (!bad.length) {
    box.hidden = true;
    box.replaceChildren();
    return;
  }
  box.hidden = false;
  box.replaceChildren(...bad.map((d) => {
    const name = srcLabel(d.source);
    const state = (SCAN[d.state] && SCAN[d.state].name) || "";
    const reason = tr(d.reason || "");
    if (state === "error") return el("span", { class: "dom-err" }, "! " + t("{name} failed: {reason}", { name, reason: reason || t("unknown error") }));
    if (state === "degraded") return el("span", {}, "~ " + t("{name} partial: {reason}", { name, reason }));
    if (state === "skipped") return el("span", { class: "dom-skip" }, "· " + t("{name} skipped: {reason}", { name, reason }));
    return el("span", { class: "dom-skip" }, "· " + t("{name} did not run", { name }));
  }));
}

// ── domain rail ──────────────────────────────────────────────────────
// Every axis as a row: score, bar, severity mix, and the reason for a domain
// that did not run. A row is also the domain filter.
function renderRail(all) {
  const rail = document.getElementById("rail");
  const byDomain = {};
  for (const f of all) (byDomain[f.source] = byDomain[f.source] || []).push(f);

  const rows = presentAxes().map((ax) => {
    const dom = (report.domains || []).find((d) => d.source === ax.source) || {};
    const state = (SCAN[dom.state] && SCAN[dom.state].name) || "done";
    const on = filters.domain.has(ax.source);
    const row = el("button", {
      class: "dom" + (ax.applicable ? "" : " na") + (ax.degraded ? " partial" : "") + (on ? " on" : ""),
      "aria-pressed": String(on),
    });
    row.append(
      el("span", { class: "n" }, srcLabel(ax.source)),
      el("span", { class: "s " + (ax.applicable ? band(ax.score) : "b-na") }, axisValueText(ax)),
      ax.applicable ? meter(ax.score, band(ax.score), ax.after_safe_fixes) : meter(0, "b-na")
    );
    for (const n of afterFixesNote(ax.applicable, ax.score, ax.after_safe_fixes, (v) => v))
      row.title = t("{n} after safe fixes", { n });

    if (!ax.applicable) {
      const note = `${scanStateWord(state)}; ${tr(dom.reason) || t("did not run")}`;
      row.append(el("span", { class: "c" }, note));
      row.title = note;
    } else {
      const mix = el("span", { class: "c" });
      const counts = {};
      for (const f of byDomain[ax.source] || []) counts[f.severity] = (counts[f.severity] || 0) + 1;
      const parts = [];
      for (const [i, sev] of Object.entries(SEV)) {
        if (counts[i]) parts.push(el("span", { class: sev.name }, `${sevWord(sev)} ${counts[i]}`));
      }
      if (!parts.length) parts.push(el("span", {}, t("clean")));
      parts.forEach((pnode, i) => { if (i) mix.append(" · "); mix.append(pnode); });
      row.append(mix);
      row.title = [mix.textContent, row.title].filter(Boolean).join(" · ");
    }

    // The same filter the chips set, so the two agree.
    row.onclick = () => {
      if (filters.domain.has(ax.source)) filters.domain.delete(ax.source);
      else { filters.domain.clear(); filters.domain.add(ax.source); }
      render();
    };
    return row;
  });

  rail.replaceChildren(el("div", { class: "rail-head" }, t("Domains · {n} findings", { n: all.length })), ...rows);
}

// ── main render ────────────────────────────────────────────────────────
function render({ refreshDetail = false } = {}) {
  const score = report.score || { applicable: false, axes: [] };

  // The score meter. When no domain ran the number would be arbitrary.
  document.getElementById("gauge").replaceChildren(
    el("span", { class: "gauge-label" }, t("Security")),
    ...(report.hasRun === false
      ? [el("span", { class: "gauge-na" }, t("Not scanned"))]
      : score.applicable === false
        ? [el("span", { class: "gauge-na" }, t("N/A: no domain could be scanned"))]
        : [meter(score.overall, band(score.overall)),
           el("span", { class: "gauge-score" }, String(score.overall), el("small", {}, "/100")),
           ...afterFixesNote(score.applicable, score.overall, score.after_safe_fixes,
                             (n) => el("span", { class: "gauge-after" }, t("{n} after safe fixes", { n })))])
  );

  // Per-axis bars, with the short domain label because the column is 72px.
  document.getElementById("axes").replaceChildren(
    ...presentAxes().map((ax) =>
      el("div", { class: "axis" + (ax.applicable ? "" : " na") + (ax.degraded ? " partial" : "") },
        el("span", { class: "axis-label" }, srcLabel(ax.source)),
        ax.applicable ? meter(ax.score, band(ax.score)) : meter(0, "b-na"),
        el("span", { class: "axis-val " + (ax.applicable ? band(ax.score) : "b-na") }, axisValueText(ax)),
        ...afterFixesNote(ax.applicable, ax.score, ax.after_safe_fixes,
                          (n) => el("span", { class: "axis-after", title: t("{n} after safe fixes", { n }) }, `+${n - ax.score}`))
      )
    )
  );

  renderDelta();
  renderTrend();
  renderDomainNotice();

  const list = document.getElementById("findings");
  const all = active(report.findings);
  const autos = all.filter(isAuto).length;
  fixallBtn.disabled = autos === 0;
  // Before the early returns, because an empty list still needs the rail.
  renderRail(all);
  renderFilterbar(all);
  const items = applyFilters(all).sort(sortComparators[sortBy] || sortComparators.severity);
  document.getElementById("findings-title-text").textContent =
    filterActive() ? t("Findings · {shown}/{n}", { shown: items.length, n: all.length }) : t("Findings · {n}", { n: all.length });

  if (all.length === 0) {
    selected = null;
    detailSeq++;
    marked.clear();
    renderBatchbar();
    if (report.hasRun === false) {
      list.replaceChildren(el("li", { class: "clean muted" }, t("No scan has run yet.")));
      document.getElementById("detail").replaceChildren(el("p", { class: "empty" }, t("Not scanned")));
      return;
    }
    // "Clean" is a claim about the whole host, so it may only be made when
    // the whole host was examined.
    const missing = incompleteDomains().length;
    list.replaceChildren(missing > 0
      ? el("li", { class: "clean muted" },
        t("No problems found in the domains that ran, but {n} did not complete.", { n: missing }))
      : el("li", { class: "clean" }, t("No problems found. Clean.")));
    document.getElementById("detail").replaceChildren(el("p", { class: "empty" }, t("Nothing to fix.")));
    return;
  }

  const currentSelected = selected && all.find((f) => f.id === selected.id && (f.service || "") === (selected.service || ""));
  if (selected && !currentSelected) selected = null;

  if (items.length === 0) {
    renderBatchbar();
    list.replaceChildren(el("li", { class: "clean muted" }, t("No findings match the filter.")));
    if (!selected) renderOverview(all, items, new Map());
    else if (refreshDetail) selectFinding(currentSelected, null);
    return;
  }

  const rows = new Map(); // finding key -> its <li>, so the overview can jump to one
  const row = (f) => {
    const li = el("li", {
      class: "finding " + sevName(f) + (isAuto(f) ? " pickable" : "") + (isPending(f) ? " pending" : ""),
      tabindex: "0",
      role: "button",
    },
      isAuto(f) ? checkbox(f) : el("span", { class: "pick-spacer" }),
      el("span", { class: "sev" }, sevAbbr(f).toUpperCase()),
      el("div", { class: "title" },
        el("div", { class: "name" }, ft(f, "title")),
        el("div", { class: "rem rem-" + f.remediation }, f.id + "  ·  " +
          (isPending(f) ? t("Applied, waiting to take effect") : remLabel(f.remediation)))
      ),
      f.service ? el("span", { class: "svc" }, f.service) : ""
    );
    li.onclick = () => selectFinding(f, li);
    li.onkeydown = (e) => {
      if (e.target && e.target.classList && e.target.classList.contains("pick")) return;
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        selectFinding(f, li);
      }
    };
    if (selected && selected.id === f.id && (selected.service || "") === (f.service || "")) li.classList.add("active");
    rows.set(fkey(f), li);
    return li;
  };

  list.replaceChildren(...items.map(row));
  renderBatchbar();

  // The overview fills the detail pane until a finding is selected.
  if (!selected) renderOverview(all, items, rows);
  else if (refreshDetail) selectFinding(currentSelected, rows.get(fkey(currentSelected)));
}

// renderOverview fills the detail pane with a read of the whole scan.
function renderOverview(all, visible, rows) {
  detailSeq++;
  const counts = {};
  for (const f of all) counts[f.severity] = (counts[f.severity] || 0) + 1;
  const autos = all.filter(isAuto).length;

  const d = document.getElementById("detail");
  const box = el("div", { class: "overview" });
  // The band table the meter reads. With no applicable score there is no
  // verdict to give.
  box.append(el("h3", {}, report.score.applicable === false
    ? t("Not scanned")
    : verdictHeading(report.score.overall)));
  box.append(el("p", { class: "over-lead" }, all.length === 1
    ? t("{n} unresolved finding in the domains that ran.", { n: all.length })
    : t("{n} unresolved findings in the domains that ran.", { n: all.length })));

  const chips = el("div", { class: "over-sev" });
  for (const [i, sev] of Object.entries(SEV)) {
    const n = counts[i] || 0;
    if (n > 0) chips.append(el("span", { class: "over-chip sev-" + sev.name },
      t("{n} {severity}", { n, severity: sev.name.toUpperCase() })));
  }
  box.append(chips);

  // The one action that needs no per-finding decision.
  if (autos > 0) {
    const btn = el("button", { class: "primary over-fixall" }, autos === 1
      ? t("Fix {n} safe finding", { n: autos })
      : t("Fix all {n} safe findings", { n: autos }));
    btn.onclick = () => document.getElementById("fixall").click();
    box.append(btn);
    box.append(el("p", { class: "over-note" },
      t("Each is backed up first and can be rolled back from History.")));
  }

  // Where the points between the score and 100 are (ScoreBreakdown.Left).
  const left = report.score.left || {};
  const pts = (n) => (n === 1 ? t("{n} pt", { n }) : t("{n} pts", { n }));
  const leftRows = [];
  if (left.pending > 0)
    leftRows.push(["+" + pts(left.pending), left.pending_count === 1
      ? t("when {n} applied fix takes effect. Restart the service it names.", { n: 1 })
      : t("when {n} applied fixes take effect. Restart the services they name.", { n: left.pending_count })]);
  if (left.review > 0)
    leftRows.push([pts(left.review), left.review_count === 1
      ? t("from {n} finding with a fix to review first.", { n: 1 })
      : t("from {n} findings with a fix to review first.", { n: left.review_count })]);
  if (left.manual > 0)
    leftRows.push([pts(left.manual), left.manual_count === 1
      ? t("from {n} finding to fix by hand. It explains how.", { n: 1 })
      : t("from {n} findings to fix by hand. Each one explains how.", { n: left.manual_count })]);
  if (left.unavailable > 0)
    leftRows.push([pts(left.unavailable), left.unavailable_count === 1
      ? t("from {n} finding with no fix yet. It goes away when the vendor's patch is released and installed.", { n: 1 })
      : t("from {n} findings with no fix yet. They go away when the vendor's patch is released and installed.", { n: left.unavailable_count })]);
  if (report.score.applicable !== false && leftRows.length) {
    box.append(el("div", { class: "over-head" }, t("Points left")));
    const ul = el("ul", { class: "over-left" });
    for (const [pts, text] of leftRows)
      ul.append(el("li", {}, el("span", { class: "pts" }, pts), el("span", {}, text)));
    box.append(ul);
  }

  const top = visible.slice(0, 6);
  if (top.length) {
    box.append(el("div", { class: "over-head" }, t("Most severe")));
    const ul = el("ul", { class: "over-jump" });
    for (const f of top) {
      const li = el("li", { class: "over-jump-row", tabindex: "0", role: "button" },
        el("span", { class: "sev " + sevName(f) }, sevAbbr(f).toUpperCase()),
        el("span", { class: "over-jump-title" }, ft(f, "title")),
        f.service ? el("span", { class: "svc" }, f.service) : ""
      );
      const open = () => {
        const row = rows.get(f.id + "|" + (f.service || ""));
        if (row) { row.scrollIntoView({ block: "nearest" }); selectFinding(f, row); }
      };
      li.onclick = open;
      li.onkeydown = (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          open();
        }
      };
      ul.append(li);
    }
    box.append(ul);
  }

  d.replaceChildren(box);
}

function selectFinding(f, li) {
  const seq = ++detailSeq;
  selected = { id: f.id, service: f.service };
  document.querySelectorAll(".finding").forEach((n) => n.classList.remove("active"));
  if (li) li.classList.add("active");
  const meta = [f.id, sevName(f).toUpperCase(), remLabel(f.remediation)];
  if (f.service) meta.push(t("service: {svc}", { svc: f.service }));
  const d = document.getElementById("detail");
  d.replaceChildren(
    el("h3", {}, ft(f, "title")),
    el("div", { class: "meta" }, meta.join("  ·  ")),
    f.description ? el("p", {}, ...rich(ft(f, "description"))) : "",
    f.how_to_fix ? el("div", { class: "howto" }, t("How to fix")) : "",
    f.how_to_fix ? el("p", {}, ...rich(ft(f, "how_to_fix"))) : "",
    f.why_no_fix ? el("div", { class: "howto" }, t("No automatic fix")) : "",
    f.why_no_fix ? el("p", { class: "whynofix" }, ...rich(tr(f.why_no_fix))) : "",
    // The translation is written per finding ID, so it lacks the names, paths
    // and counts the English has.
    translated(f) ? el("details", { class: "original" },
      el("summary", {}, t("Original text (English)")),
      el("p", {}, el("b", {}, f.title)),
      f.description ? el("p", {}, f.description) : "",
      f.how_to_fix ? el("p", {}, f.how_to_fix) : "") : ""
  );
  if (isFixable(f)) {
    const box = el("div", { class: "fixbox" },
      el("div", { class: "fixbox-head" }, t("Fix preview")),
      el("div", { class: "fixbox-body" }, el("p", { class: "meta" }, t("Loading fix preview…"))));
    d.append(box);
    loadPreview(f, box, seq);
  }
  if (AI_OK) {
    const explainBtn = el("button", { onclick: (ev) => explainAI(f, ev.target) }, t("Explain with AI"));
    d.append(el("div", { class: "detail-actions" }, explainBtn));
  }
  // One column (a phone): the detail is below the list, so bring it into view.
  if (window.matchMedia("(max-width: 820px)").matches) d.scrollIntoView({ behavior: "smooth", block: "start" });
}

// rich splits text on `backticks` and renders the quoted parts as code.
function rich(text) {
  const out = [];
  String(text || "").split(/(`[^`]+`)/).forEach((part) => {
    if (!part) return;
    out.push(part.length > 2 && part.startsWith("`") && part.endsWith("`") ? el("code", {}, part.slice(1, -1)) : part);
  });
  return out;
}

// AI_OK is whether an advisory AI provider answers (GET /api/ai).
let AI_OK = false;

// explainAI asks the server for the advisory AI explanation. With no provider
// the server answers with ai_error, which renders as a note.
async function explainAI(f, btn) {
  const seq = detailSeq;
  const d = document.getElementById("detail");
  const old = d.querySelector(".aibox");
  if (old) old.remove();
  const box = el("div", { class: "aibox" }, el("div", { class: "meta" }, t("Asking the AI model…")));
  d.append(box);
  if (btn) btn.disabled = true;
  try {
    const ex = await api(`/api/explain?id=${encodeURIComponent(f.id)}&service=${encodeURIComponent(f.service || "")}`);
    if (seq !== detailSeq) return;
    box.replaceChildren(
      el("div", { class: "howto" }, t("AI explanation (advisory)")),
      ex.ai ? el("p", {}, ex.ai) : el("p", { class: "meta" }, tr(ex.ai_error) || t("The AI model returned no answer."))
    );
  } catch (e) {
    if (seq !== detailSeq) return;
    box.replaceChildren(el("p", { class: "meta" }, t("AI explanation failed: {err}", { err: e.message })));
  } finally {
    if (btn && seq === detailSeq) btn.disabled = false;
  }
}

// loadPreview fetches a finding's fix preview into a box already in #detail,
// or says there why it could not.
async function loadPreview(f, box, seq) {
  try {
    const p = await api(`/api/preview?id=${encodeURIComponent(f.id)}&service=${encodeURIComponent(f.service || "")}`);
    if (seq !== detailSeq) return;
    drawPreviewInto(box, f, p);
  } catch (e) {
    if (seq !== detailSeq) return;
    box.querySelector(".fixbox-body").replaceChildren(el("p", { class: "meta" }, t("Preview failed: {err}", { err: e.message })));
  }
}

// drawPreviewInto renders a fetched preview into a box, redrawn each time a
// different alternative is chosen.
function drawPreviewInto(box, f, p) {
  let chosen = 0;
  const head = box.querySelector(".fixbox-head");
  const body = box.querySelector(".fixbox-body");
  const draw = () => {
    const a = p.actions[chosen];
    head.textContent = tr(p.label);
    const apply = el("button", { class: "primary" }, t("Apply"));
    apply.onclick = () => applyFix(f, chosen, apply);
    // A fix that names something to check first keeps Apply off until the
    // reader ticks it (internal/fix/checkfirst.go).
    let confirm = "";
    if (a.check_first) {
      apply.disabled = true;
      const tick = Object.assign(document.createElement("input"), { type: "checkbox" });
      tick.onchange = () => { apply.disabled = !tick.checked; };
      confirm = el("div", { class: "checkfirst" },
        el("div", { class: "howto" }, t("Before you apply")),
        el("label", {}, tick, " " + tr(a.check_first)));
    }
    body.replaceChildren(
      p.actions.length > 1 ? altPicker(p, chosen, (i) => { chosen = i; draw(); }) : "",
      a.benefit ? el("div", { class: "benefit" }, "✓  " + tr(a.benefit)) : "",
      a.warning ? el("div", { class: "warn" }, "⚠  " + tr(a.warning)) : "",
      el("ul", { class: "fixfacts" }, ...fixFacts(a).map((t) => el("li", {}, t))),
      confirm,
      el("details", { class: "change" },
        el("summary", {}, a.type === "exec" ? t("Show the commands") : t("Show the exact change")),
        actionBody(a)),
      el("div", { class: "row" }, apply)
    );
  };
  draw();
}

// fixFacts says whether this action can be undone and when it takes effect.
function fixFacts(a) {
  const out = [];
  if (a.type === "exec") out.push(t("Runs a command. Hostveil cannot roll it back."));
  else if (a.irreversible) out.push(t("Hostveil cannot roll this back. History only records it."));
  else out.push(t("Backed up first. You can roll it back from History."));
  if (a.takes_effect_on) out.push(t("Takes effect after {when}.", { when: tr(a.takes_effect_on) }));
  return out;
}

function altPicker(p, chosen, onpick) {
  return el("div", { class: "alts" },
    ...p.actions.map((a, i) => {
      const input = Object.assign(document.createElement("input"),
        { type: "radio", name: "alt", checked: i === chosen });
      input.onchange = () => onpick(i);
      return el("label", {}, input, " " + tr(a.label) + (i === 0 ? " " + t("(recommended)") : ""));
    })
  );
}

// An unrecognised action type must say so: an empty box beside Apply reads as
// "this fix changes nothing".
function actionBody(a) {
  // An edit that restarts something shows the diff and then the commands.
  if (a.type === "edit" && a.commands && a.commands.length)
    return el("div", {}, diffPre(a.diff), el("p", { class: "muted" }, t("Then these commands run:")), cmdList(a.commands));
  if (a.type === "edit" || a.type === "mode") return diffPre(a.diff);
  if (a.type === "exec") return cmdList(a.commands);
  return el("pre", { class: "diff" }, t("(no preview available for action type {type})", { type: a.type }));
}

function diffPre(diff) {
  const pre = el("pre", { class: "diff" });
  (diff || "").split("\n").forEach((line) => {
    let cls = "ctx";
    if (line.startsWith("+") && !line.startsWith("+++")) cls = "add";
    else if (line.startsWith("-") && !line.startsWith("---")) cls = "del";
    pre.append(el("span", { class: cls }, line + "\n"));
  });
  return pre;
}

function cmdList(cmds) {
  const pre = el("pre", { class: "diff" });
  (cmds || []).forEach((c) => pre.append(el("span", { class: "ctx" }, "$ " + c.join(" ") + "\n")));
  return pre;
}

async function applyFix(f, action, btn) {
  const run = async () => {
    try {
      const o = await api("/api/fix", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id: f.id, service: f.service || "", action }),
      });
      // The outcome carries the restart hint and verify_message, which the
      // engine words: a written file is not in force until the service reloads.
      showOutcomeModal(t("Fix applied"), o);
      await refresh();
    } catch (e) { flash(t("Fix failed: {err}", { err: e.message }), true); }
  };
  return btn ? whileBusy(btn, t("Applying…"), run) : run();
}

// ── history + rollback ─────────────────────────────────────────────────
async function showHistory() {
  const seq = ++detailSeq;
  let res;
  try {
    res = await api("/api/history");
  } catch (e) {
    if (seq === detailSeq) flash(t("Could not load history: {err}", { err: e.message }), true);
    return;
  }
  if (seq !== detailSeq) return;

  const cps = res.checkpoints || [];
  selected = null;
  document.querySelectorAll(".finding").forEach((n) => n.classList.remove("active"));
  const d = document.getElementById("detail");
  d.replaceChildren(
    el("h3", {}, t("Applied fixes")),
    el("div", { class: "meta" }, cps.length === 1
      ? t("{n} fix  ·  newest first", { n: 1 })
      : t("{n} fixes  ·  newest first", { n: cps.length }))
  );
  // Some checkpoints could not be read, and those cannot be rolled back.
  if (res.warning) {
    d.append(el("div", { class: "warn" }, "⚠  " + tr(res.warning)));
  }
  if (!cps.length) {
    d.append(el("p", { class: "empty" }, t("No fixes have been applied yet.")));
    return;
  }
  cps.forEach((cp) => d.append(checkpointBox(cp)));
}

// ── AI advisory ───────────────────────────────────────────────────────
// Every fixable finding's benefit and cost, judged against the host description,
// which is edited here too.
async function showAdvise() {
  const seq = ++detailSeq;
  selected = null;
  document.querySelectorAll(".finding").forEach((n) => n.classList.remove("active"));
  const d = document.getElementById("detail");
  d.replaceChildren(el("h3", {}, t("Should these fixes be applied here?")));

  let ctx = "";
  try {
    ctx = (await api("/api/ai-context")).text || "";
  } catch (e) {
    if (seq === detailSeq) flash(t("Could not load the host description: {err}", { err: e.message }), true);
  }
  if (seq !== detailSeq) return;

  const textarea = Object.assign(document.createElement("textarea"), {
    className: "ctxinput", value: ctx,
    placeholder: t("Describe this host in one line: what it is for, and whether you prefer new versions or stability."),
  });
  const saveBtn = el("button", {}, t("Save"));
  d.append(el("div", { class: "fixbox ctxbox" },
    el("div", { class: "fixbox-head" }, t("This host")),
    el("div", { class: "fixbox-body" }, textarea, el("div", { class: "row" }, saveBtn))));

  const resultBody = el("div", { class: "fixbox-body" }, el("p", { class: "meta" }, t("Judging every fixable finding…")));
  d.append(el("div", { class: "fixbox" }, resultBody));

  const loadAdvice = async () => {
    const advSeq = detailSeq;
    resultBody.replaceChildren(el("p", { class: "meta" }, t("Judging every fixable finding…")));
    try {
      const adv = await api("/api/advise");
      if (advSeq !== detailSeq) return;
      resultBody.replaceChildren(
        el("pre", { class: "advise-plain" }, adv.plain),
        adv.ai ? el("div", { class: "aibox" },
          el("div", { class: "howto" }, t("AI verdict (advisory)")), el("p", {}, adv.ai)) : "",
        !adv.ai && adv.ai_error ? el("div", { class: "aibox" },
          el("div", { class: "howto" }, t("AI verdict (advisory)")), el("p", { class: "meta" }, tr(adv.ai_error))) : ""
      );
    } catch (e) {
      if (advSeq !== detailSeq) return;
      resultBody.replaceChildren(el("p", { class: "meta" }, t("Advise failed: {err}", { err: e.message })));
    }
  };

  saveBtn.onclick = () => whileBusy(saveBtn, t("Saving…"), async () => {
    await api("/api/ai-context", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: textarea.value }),
    });
    if (seq !== detailSeq) return;
    await loadAdvice();
  });

  await loadAdvice();
}

function checkpointBox(cp) {
  const when = new Date(cp.created_at).toLocaleString();
  const body = el("div", { class: "fixbox-body" });
  const undone = cp.rolled_back_at ? new Date(cp.rolled_back_at).toLocaleString() : "";

  if (undone) {
    // Kept in the log; the original file is already back.
    if (cp.diff) body.append(diffPre(cp.diff));
    body.append(el("p", { class: "empty" },
      t("Rolled back at {when}.", { when: undone })));
  } else if (cp.reversible) {
    if (cp.diff) body.append(diffPre(cp.diff));
    if (cp.restart_service) {
      body.append(el("div", { class: "warn" },
        "⚠  " + t("You may need to restart '{svc}'. If it is a container, recreate it instead.", { svc: cp.restart_service })));
    }
    const btn = el("button", {}, t("Roll back"));
    btn.onclick = () => rollback(cp, btn);
    body.append(el("div", { class: "row" }, btn));
  } else {
    // Exec fixes back up no files, so show what ran.
    if (cp.commands) body.append(cmdList(cp.commands));
    body.append(el("p", { class: "empty" },
      t("Hostveil has no backup for this fix, so it cannot roll it back. Undo it by hand if you need to.")));
  }

  return el("div", { class: "fixbox" },
    el("div", { class: "fixbox-head" },
      `${when}  ·  ${cp.finding_id}  ·  ${tr(cp.label)}` + (undone ? `  ·  ${t("Rolled back")}` : "")),
    body);
}

async function rollback(cp, btn) {
  const ok = await confirmModal(t("Roll back \"{label}\"?", { label: tr(cp.label) }),
    t("This restores what was there before the fix."), t("Roll back"));
  if (!ok) return;
  const run = async () => {
    const post = (force) => api("/api/rollback", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ checkpoint_id: cp.id, force }),
    });
    try {
      let o;
      try {
        o = await post(false);
      } catch (e) {
        // 409 is the engine declining: the file changed after the fix, and
        // restoring would discard that. Rollback keeps no checkpoint of its
        // own, so ask again before forcing it.
        if (e.status !== 409) throw e;
        const overwrite = await confirmModal(t("Overwrite it anyway?"),
          e.message + ". " + t("Rolling back would overwrite the file with Hostveil's backup and discard those edits. Rollback keeps no backup of its own, so this cannot be undone."),
          t("Overwrite"));
        if (!overwrite) return;
        o = await post(true);
      }
      const n = o.restored_files ? o.restored_files.length : 0;
      showOutcomeModal(t("Rolled back"), {
        new_score: o.new_score,
        restart_hint: o.restart_service,
        verify_message: n === 1 ? t("Restored {n} file.", { n }) : t("Restored {n} files.", { n }),
      });
      await refresh();
      await showHistory();
    } catch (e) {
      flash(t("Rollback failed: {err}", { err: e.message }), true);
    }
  };
  return btn ? whileBusy(btn, t("Rolling back…"), run) : run();
}

async function refresh() { report = await api("/api/result"); render({ refreshDetail: true }); }

// refreshTrend is called on load and after a rescan: a fix does not change the
// saved scans.
async function refreshTrend() {
  try {
    trend = await api("/api/trend");
  } catch (e) {
    trend = null; // a trend that cannot be read costs the trend line, nothing else
  }
  if (report) renderTrend();
}

function flash(msg, isErr) {
  const s = document.getElementById("status");
  s.textContent = msg;
  s.className = "status" + (isErr ? " err" : "");
  s.hidden = false;
  clearTimeout(flash._t);
  flash._t = setTimeout(() => (s.hidden = true), 6000);
}

// ── modal ──────────────────────────────────────────────────────────────
// blocking is set while a batch runs, so the dialog cannot be dismissed.
function openModal(contentEl, { blocking = false } = {}) {
  const dlg = document.getElementById("modal");
  document.getElementById("modal-body").replaceChildren(contentEl);
  dlg.toggleAttribute("data-busy", blocking);
  if (!dlg.open) dlg.showModal();
}
function closeModal() {
  const dlg = document.getElementById("modal");
  if (dlg.open) dlg.close();
}
document.getElementById("modal").addEventListener("cancel", (e) => {
  if (e.target.hasAttribute("data-busy")) e.preventDefault();
});
document.getElementById("modal").addEventListener("click", (e) => {
  // A click on the <dialog> itself, outside its content, is on the backdrop.
  if (e.target === e.currentTarget && !e.currentTarget.hasAttribute("data-busy")) closeModal();
});

// showOutcomeModal renders the result of one fix or one rollback. o is a
// model.FixOutcome or the same shape built by rollback().
function showOutcomeModal(title, o) {
  const lines = [];
  if (o.new_score) lines.push(el("p", {}, o.new_score.applicable ? t("Score: {n}/100", { n: o.new_score.overall }) : t("Score: N/A")));
  if (o.restart_hint) lines.push(el("p", { class: "warn" }, t("You may need to restart '{svc}'. If it is a container, recreate it instead.", { svc: o.restart_hint })));
  if (o.verify_message) lines.push(el("p", {}, tr(o.verify_message)));
  if (o.checkpoint_id) lines.push(el("p", { class: "meta" }, t("Rollback ID: {id}", { id: o.checkpoint_id })));
  const done = el("button", { class: "primary" }, t("Done"));
  done.onclick = closeModal;
  openModal(el("div", {}, el("h3", {}, title), ...lines, el("div", { class: "row" }, done)));
}

// confirmModal asks a yes/no question in the page's own modal. It resolves false
// however the dialog is dismissed.
function confirmModal(title, message, confirmLabel = t("Confirm")) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      resolve(result);
      closeModal();
    };
    const yes = el("button", { class: "primary", onclick: () => finish(true) }, confirmLabel);
    const no = el("button", { onclick: () => finish(false) }, t("Cancel"));
    openModal(el("div", {}, el("h3", {}, title), el("p", {}, message), el("div", { class: "row" }, yes, no)));
    document.getElementById("modal").addEventListener("close", () => finish(false), { once: true });
  });
}

// ── theme picker ───────────────────────────────────────────────────────
// /theme.js supplies the list and has already restored the saved choice.
function initThemePicker() {
  const sel = document.getElementById("theme");
  const themes = window.HOSTVEIL_THEMES || [];
  if (!sel || !themes.length) return;

  const current = document.documentElement.getAttribute("data-theme") ||
    window.HOSTVEIL_THEME_DEFAULT || themes[0].id;
  sel.replaceChildren(...themes.map((t) => {
    const o = el("option", { value: t.id }, t.name);
    if (t.id === current) o.selected = true;
    return o;
  }));
  sel.onchange = () => {
    document.documentElement.setAttribute("data-theme", sel.value);
    // Saved per browser; the server's own theme does not change.
    try { localStorage.setItem("hostveil.theme", sel.value); } catch (e) { /* private mode */ }
  };
}

// ── sort control ───────────────────────────────────────────────────────
// Not remembered across sessions.
function initSortPicker() {
  const sel = document.getElementById("sort");
  if (!sel) return;
  sel.value = sortBy;
  sel.onchange = () => {
    sortBy = sel.value;
    if (report) render();
  };
}

initThemePicker();
initSortPicker();

document.getElementById("history").onclick = showHistory;
// The name in the status bar returns the detail pane to the overview.
document.getElementById("home").onclick = () => {
  selected = null;
  if (report) render();
};
document.getElementById("advise").onclick = showAdvise;

// Export opens a modal to choose the format, then fetches /api/export. A plain
// link would replace the page with an error document on a 409 or 400.
const exportBtn = document.getElementById("export");
exportBtn.onclick = () => {
  const formats = M.exportFormats || [];
  let chosen = formats[0] && formats[0].id;
  const list = el("div", { class: "modal-fmt" },
    ...formats.map((f, i) => {
      const input = Object.assign(document.createElement("input"),
        { type: "radio", name: "fmt", checked: i === 0 });
      input.onchange = () => { chosen = f.id; };
      return el("label", {}, input, " " + tr(f.label));
    })
  );
  const dl = el("button", { class: "primary" }, t("Download"));
  const cancel = el("button", { onclick: closeModal }, t("Cancel"));
  dl.onclick = () => whileBusy(dl, t("Exporting…"), async () => {
    const res = await fetch("/api/export?format=" + encodeURIComponent(chosen));
    if (!res.ok) throw new Error(tr((await res.text()).trim()) || res.statusText);
    const blob = await res.blob();
    const cd = res.headers.get("content-disposition") || "";
    const name = /filename="([^"]+)"/.exec(cd)?.[1] || ("hostveil-report." + chosen);
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    closeModal();
  });
  openModal(el("div", {}, el("h3", {}, t("Export")), list, el("div", { class: "row" }, dl, cancel)));
};

// whileBusy disables a button for the duration of the work it starts and reports
// a failure. The engine runs one scan or fix at a time, so a second click would
// only queue behind the first.
async function whileBusy(el, label, fn) {
  if (el.disabled) return;
  const original = el.textContent;
  el.disabled = true;
  el.textContent = label;
  try {
    await fn();
  } catch (e) {
    flash(t("{action} failed: {err}", { action: original, err: e.message }), true);
  } finally {
    el.disabled = false;
    el.textContent = original;
  }
}

// The server answers 202 and scans in the background; the page polls the status
// route. A 409 means a scan is already running, so it polls that one.
const rescanBtn = document.getElementById("rescan");
rescanBtn.onclick = () => whileBusy(rescanBtn, t("Rescanning…"), async () => {
  marked.clear();
  const res = await fetch("/api/rescan", { method: "POST", headers: { "Content-Type": "application/json" } });
  if (!res.ok && res.status !== 409) throw new Error(tr((await res.text()).trim()) || res.statusText);
  await watchScan(t("Rescanning"));
  flash(t("Rescan complete."));
});

// scanStartedAt is set by pollRescan and read by renderScanProgress for the
// elapsed clock. Only one scan runs at a time.
let scanStartedAt = null;

// formatElapsed mirrors the TUI's clock. There is no time estimate: most domains
// finish in under a second, and the CVE domain can take minutes.
function formatElapsed(ms) {
  const total = Math.floor(ms / 1000);
  if (total < 60) return total + "s";
  const m = Math.floor(total / 60), s = total % 60;
  return m + ":" + String(s).padStart(2, "0");
}

// scanStateWord is the label a domain's row shows, in the TUI's wording. The
// wire name "degraded" reads as "partial" here.
function scanStateWord(state) {
  switch (state) {
    case "running": return t("scanning…");
    case "done": return t("done");
    case "skipped": return t("skipped");
    case "degraded": return t("partial");
    case "error": return t("failed");
    default: return t("waiting"); // pending, or a state this page has never seen
  }
}

// scanStateClass gives each state the color it has elsewhere on the page.
function scanStateClass(state) {
  switch (state) {
    case "done": return "scan-done";
    case "error": return "scan-error";
    case "degraded": return "scan-degraded";
    case "skipped": return "scan-skipped";
    case "running": return "scan-running";
    default: return "scan-pending";
  }
}

// renderScanProgress shows a running scan: an overall bar in the axes strip, a
// per-domain checklist in the detail pane, and a line in the findings list.
//
// domains is what /api/rescan/status has heard so far. The full roster comes
// from SRC, so a domain that has not started reads as "waiting".
function renderScanProgress(verb, domains) {
  detailSeq++;
  const bySource = {};
  (domains || []).forEach((d) => { bySource[d.source] = d; });
  // An opt-in domain nobody asked for never starts, and a presence-gated one
  // may not apply here. Counting either would keep the total out of reach.
  const roster = Object.keys(SRC).sort(byRank(SRC)).filter((s) => {
    const d = bySource[s];
    if (!d) return !SRC[s].optin;
    return !isAbsent(d);
  });
  const total = roster.length;
  const done = roster.filter((s) => {
    const state = (bySource[s] || {}).state;
    return state && state !== "running" && state !== "pending";
  }).length;

  const elapsed = scanStartedAt ? formatElapsed(Date.now() - scanStartedAt) : "0s";
  const pct = total ? (done / total) * 100 : 0;
  // At least one segment lit once anything has finished.
  const bar = meter(done > 0 ? Math.max(pct, 100 / total) : pct, "b-safe");
  document.getElementById("axes").replaceChildren(
    el("div", { class: "scan-status" },
      el("span", {}, t("{verb}… {done} of {total} domains", { verb, done, total })),
      bar,
      el("span", { class: "scan-elapsed" }, elapsed))
  );

  document.getElementById("detail").replaceChildren(
    el("div", { class: "scan-domains" },
      ...roster.map((s) => {
        const state = (bySource[s] || {}).state || "pending";
        return el("div", { class: "scan-domain-row" },
          el("span", {}, srcLabel(s)),
          el("span", { class: scanStateClass(state) }, scanStateWord(state)));
      }))
  );

  // A rescan keeps the last list on screen, dimmed.
  const list = document.getElementById("findings");
  if (report && report.findings && report.findings.length) list.classList.add("stale");
  else list.replaceChildren(el("li", { class: "clean muted" }, t("Scanning the host…")));
}

// pollRescan resolves when the running scan finishes, rendering its progress
// about once a second and once before the first response. verb is "Rescanning"
// or, on the first load, "Scanning".
async function pollRescan(verb) {
  scanStartedAt = Date.now();
  renderScanProgress(verb, []);
  for (;;) {
    const st = await api("/api/rescan/status");
    renderScanProgress(verb, st.domains);
    if (!st.running) return;
    await new Promise((r) => setTimeout(r, 1000));
  }
}

// watchScan waits out a running scan, then reloads the result and the trend.
async function watchScan(verb) {
  try {
    await pollRescan(verb);
  } finally {
    document.getElementById("findings").classList.remove("stale");
  }
  selected = null;
  report = await api("/api/result");
  render();
  await refreshTrend();
}

const fixallBtn = document.getElementById("fixall");
fixallBtn.onclick = async () => {
  if (!report) return;
  const autoFindings = active(report.findings).filter(isAuto);
  const autos = autoFindings.length;
  if (!autos) return;
  const after = report.score.after_safe_fixes;
  const ok = await confirmModal(t("Apply every safe fix?"),
    t("Hostveil applies {n} safe fixes now. Each is backed up first and can be rolled back from History. Score: {from} now, about {to} after.",
      { n: autos, from: report.score.overall, to: after }),
    t("Fix all safe"));
  if (!ok) return;
  const findings = autoFindings.map((f) => ({ id: f.id, service: f.service || "", title: ft(f, "title") }));
  applyMany(findings, t("Fixing"));
};

function setActionsDisabled(disabled) {
  for (const id of ["export", "advise", "history", "rescan", "fixall"]) {
    const b = document.getElementById(id);
    if (b) b.disabled = disabled;
  }
}

// boot loads the page for the first time, which can be while Hostveil's own
// first scan is still running. The status and the result are fetched together to
// save a round trip; if a scan is running, that result is stale and watchScan
// fetches the new one.
async function boot() {
  const [st, rep, ai] = await Promise.all([api("/api/rescan/status"), api("/api/result"),
    api("/api/ai").catch(() => ({}))]);
  AI_OK = !!(ai && ai.available);
  if (!st.running) {
    setActionsDisabled(false);
    report = rep;
    render();
    await refreshTrend();
    return;
  }
  setActionsDisabled(true);
  try {
    await watchScan(t("Scanning"));
  } finally {
    setActionsDisabled(false);
    fixallBtn.disabled = !(report && active(report.findings).some(isAuto));
  }
}

loadCatalog()
  .then(() => { initLangPicker(); return boot(); })
  .catch((e) => flash(t("Failed to load: {err}", { err: e.message }), true));
