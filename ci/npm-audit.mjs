#!/usr/bin/env node
// The npm audit gate: fail on any high or critical advisory, unless
// ci/npm-audit-ignore lists it with an expiry date and a reason. An
// advisory whose severity is missing or not one npm defines also fails,
// so a report the gate does not understand can never pass.
//
//   node ci/npm-audit.mjs [--ignore FILE] [--report FILE] [--today YYYY-MM-DD]
//
// With no --report it runs `npm audit --json` in the current directory,
// bounded by a 120 s timeout.
// --today (or NPM_AUDIT_TODAY) fixes the date the expiry is judged
// against; the default is today in UTC.
//
// It fails closed:
//   - any high, critical, or unknown-severity advisory that isn't listed;
//   - a listed advisory whose expiry has passed, or that the report
//     names on a different package than the line does;
//   - a listed advisory that the report no longer contains, so stale
//     entries get removed;
//   - an ignore line it can't parse, or one id listed twice;
//   - a report it can't read: not JSON, an npm error, no
//     vulnerabilities object, or an npm exit code other than 0 or 1;
//   - an `npm audit` that does not finish within the timeout;
//   - a report that counts high or critical findings but names no
//     advisory for them.

import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const BLOCKING = new Set(["high", "critical"]);
const KNOWN = new Set(["info", "low", "moderate", "high", "critical"]);
export const AUDIT_TIMEOUT_MS = 120_000;
const GHSA = /GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}/i;
const LINE = /^(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\s+(\S+)\s+(\d{4}-\d{2}-\d{2})\s+(\S.*)$/i;

export function parseIgnore(text) {
  const entries = new Map();
  const problems = [];
  text.split("\n").forEach((raw, i) => {
    const line = raw.trim();
    if (line === "" || line.startsWith("#")) return;
    const m = LINE.exec(line);
    if (!m) {
      problems.push(`ignore line ${i + 1} is not "<GHSA id> <package> <YYYY-MM-DD> <reason>": ${line}`);
      return;
    }
    const [, id, pkg, expires, reason] = m;
    const d = new Date(`${expires}T00:00:00Z`);
    if (Number.isNaN(d.getTime()) || d.toISOString().slice(0, 10) !== expires) {
      problems.push(`ignore line ${i + 1} has no real date: ${expires}`);
      return;
    }
    const key = id.toLowerCase();
    if (entries.has(key)) {
      problems.push(`ignore line ${i + 1} lists ${id} a second time`);
      return;
    }
    entries.set(key, { id, pkg, expires, reason, line: i + 1 });
  });
  return { entries, problems };
}

// The advisories in a report, one per advisory however many packages
// reach it. npm puts the advisory objects in `via`, each naming the
// package it is about; a package that only depends on a vulnerable one
// carries that package's name as a plain string there. The gate judges
// advisories, never packages: a dependent with an advisory of its own
// has its own object, which an entry for another advisory can't excuse.
export function advisories(report) {
  const problems = [];
  if (report === null || typeof report !== "object" || Array.isArray(report)) {
    return { found: [], problems: ["the audit report is not a JSON object"] };
  }
  if (report.error) {
    const e = report.error;
    return { found: [], problems: [`npm audit failed: ${e.code ?? ""} ${e.summary ?? JSON.stringify(e)}`.trim()] };
  }
  const vulns = report.vulnerabilities;
  if (vulns === null || typeof vulns !== "object" || Array.isArray(vulns)) {
    return { found: [], problems: ["the audit report has no vulnerabilities object"] };
  }
  const byKey = new Map();
  for (const [pkg, v] of Object.entries(vulns)) {
    for (const via of Array.isArray(v?.via) ? v.via : []) {
      if (via === null || typeof via !== "object") continue;
      const url = String(via.url ?? "");
      const m = GHSA.exec(url);
      const id = m ? m[0] : null;
      const key = id ? id.toLowerCase() : `source:${via.source ?? url}`;
      const severity = String(via.severity ?? "").toLowerCase();
      const a = byKey.get(key) ?? { id, url, severity, title: via.title ?? "", packages: new Set() };
      a.packages.add(via.name ?? pkg);
      byKey.set(key, a);
    }
  }
  const found = [...byKey.values()];
  const counted = report.metadata?.vulnerabilities ?? {};
  const countedBlocking = (counted.high ?? 0) + (counted.critical ?? 0);
  if (countedBlocking > 0 && !found.some((a) => BLOCKING.has(a.severity))) {
    problems.push(`the report counts ${countedBlocking} high or critical findings but names no advisory for them`);
  }
  return { found, problems };
}

export function judge(report, ignoreText, today) {
  const { entries, problems: ignoreProblems } = parseIgnore(ignoreText);
  const { found, problems: reportProblems } = advisories(report);
  const failures = [...ignoreProblems, ...reportProblems];
  const notes = [];
  const used = new Set();
  for (const a of found) {
    const key = a.id?.toLowerCase();
    if (key && entries.has(key)) used.add(key);
    const known = KNOWN.has(a.severity);
    if (!BLOCKING.has(a.severity) && known) continue;
    const what = `${a.severity || "unknown"} ${a.id ?? a.url} (${[...a.packages].join(", ")})${a.title ? `: ${a.title}` : ""}`;
    const e = key ? entries.get(key) : undefined;
    if (!e) {
      failures.push(known ? `${what}` : `${what}: the severity is not one the gate knows, so it blocks`);
    } else if (![...a.packages].every((p) => p === e.pkg)) {
      failures.push(`${what}: ignore line ${e.line} lists it for ${e.pkg}`);
    } else if (today > e.expires) {
      failures.push(`${what}: its ignore entry expired on ${e.expires} (line ${e.line})`);
    } else {
      notes.push(`ignored until ${e.expires}: ${what}. Reason: ${e.reason}`);
    }
  }
  for (const [key, e] of entries) {
    if (!used.has(key)) {
      failures.push(`ignore line ${e.line} lists ${e.id}, which the report no longer contains: remove the line`);
    }
  }
  return { failures, notes };
}

function arg(name) {
  const i = process.argv.indexOf(name);
  return i === -1 ? undefined : process.argv[i + 1];
}

export function runAudit({ timeout = AUDIT_TIMEOUT_MS, env = process.env } = {}) {
  const seconds = timeout / 1000;
  try {
    return execFileSync("npm", ["audit", "--json"], { encoding: "utf8", maxBuffer: 64 << 20, timeout, env });
  } catch (err) {
    // npm audit exits 1 when it finds anything; that's still a report.
    if (err.status === 1 && typeof err.stdout === "string") return err.stdout;
    if (err.signal) {
      throw new Error(`npm audit did not finish within ${seconds}s (killed by ${err.signal}): ${String(err.stderr ?? err.message).trim()}`);
    }
    throw new Error(`npm audit exited ${err.status ?? "?"}: ${String(err.stderr ?? err.message).trim()}`);
  }
}

function main() {
  const ignorePath = arg("--ignore");
  const reportPath = arg("--report");
  const today = arg("--today") ?? process.env.NPM_AUDIT_TODAY ?? new Date().toISOString().slice(0, 10);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(today)) {
    console.error(`npm-audit: --today must be YYYY-MM-DD, got ${today}`);
    return 2;
  }
  let report;
  try {
    report = JSON.parse(reportPath ? readFileSync(reportPath, "utf8") : runAudit());
  } catch (err) {
    console.error(`npm-audit: could not read the audit report: ${err.message}`);
    return 1;
  }
  const ignoreText = ignorePath ? readFileSync(ignorePath, "utf8") : "";
  const { failures, notes } = judge(report, ignoreText, today);
  for (const n of notes) console.log(`npm-audit: ${n}`);
  for (const f of failures) console.error(`npm-audit: FAIL ${f}`);
  if (failures.length > 0) return 1;
  console.log("npm-audit: no blocking advisory left");
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  process.exitCode = main();
}
