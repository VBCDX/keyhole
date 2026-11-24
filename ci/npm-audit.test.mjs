// Tests for the npm audit gate: node --test ci/npm-audit.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { judge, parseIgnore, advisories, runAudit } from "./npm-audit.mjs";

const here = dirname(fileURLToPath(import.meta.url));
// A real `npm audit --json` report for web/package-lock.json: one advisory
// (picomatch), reached through six other packages.
const REAL = JSON.parse(readFileSync(join(here, "npm-audit-fixtures/picomatch-high.json"), "utf8"));
const PICO = "GHSA-fc5q-39xc-vjpf";
const TODAY = "2026-11-17";

function report(advs) {
  const vulnerabilities = {};
  const counts = { info: 0, low: 0, moderate: 0, high: 0, critical: 0 };
  for (const a of advs) {
    vulnerabilities[a.name] = {
      name: a.name,
      severity: a.severity,
      via: [{ source: a.source, name: a.name, title: "t", url: `https://github.com/advisories/${a.id}`, severity: a.severity, range: "*" }],
    };
    counts[a.severity] = (counts[a.severity] ?? 0) + 1;
  }
  return { auditReportVersion: 2, vulnerabilities, metadata: { vulnerabilities: counts } };
}
const clean = report([]);
const crit = report([{ name: "x", id: "GHSA-aaaa-bbbb-cccc", severity: "critical", source: 1 }]);
const moderate = report([{ name: "y", id: "GHSA-dddd-eeee-ffff", severity: "moderate", source: 2 }]);

// The real report plus a high advisory on micromatch itself, a package
// that also depends on picomatch: ignoring picomatch must not excuse it.
const withDependent = structuredClone(REAL);
withDependent.vulnerabilities.micromatch = {
  name: "micromatch",
  severity: "high",
  via: ["picomatch", { source: 9, name: "micromatch", title: "own", url: "https://github.com/advisories/GHSA-gggg-hhhh-jjjj", severity: "high", range: "*" }],
};
withDependent.metadata.vulnerabilities.high += 1;

const ok = (r, ign, today = TODAY) => judge(r, ign, today).failures;

test("the gate, row by row", () => {
  const rows = [
    // [name, report, ignore text, today, should pass]
    ["a clean report passes", clean, "", TODAY, true],
    ["the real report with nothing ignored fails", REAL, "", TODAY, false],
    ["the real report with picomatch ignored passes", REAL, `${PICO} picomatch 2027-01-17 build time only\n`, TODAY, true],
    ["the id matches whatever its case", REAL, `${PICO.toUpperCase()} picomatch 2027-01-17 r\n`, TODAY, true],
    ["on the expiry day itself it still passes", REAL, `${PICO} picomatch 2027-01-17 r\n`, "2027-01-17", true],
    ["the day after the expiry it fails", REAL, `${PICO} picomatch 2027-01-17 r\n`, "2027-01-18", false],
    ["a stale entry fails", clean, `${PICO} picomatch 2027-01-17 r\n`, TODAY, false],
    ["a critical advisory fails", crit, "", TODAY, false],
    ["a dependent's own advisory fails although picomatch is ignored", withDependent, `${PICO} picomatch 2027-01-17 r\n`, TODAY, false],
    ["an entry naming the wrong package fails", REAL, `${PICO} micromatch 2027-01-17 r\n`, TODAY, false],
    ["a line with no package fails", REAL, `${PICO} 2027-01-17 r\n`, TODAY, false],
    ["ignoring one advisory doesn't ignore another", crit, `${PICO} picomatch 2027-01-17 r\n`, TODAY, false],
    ["a moderate advisory alone passes", moderate, "", TODAY, true],
    ["a moderate advisory can be listed without going stale", moderate, "GHSA-dddd-eeee-ffff y 2027-01-17 r\n", TODAY, true],
    ["a line with no reason fails", REAL, `${PICO} picomatch 2027-01-17\n`, TODAY, false],
    ["a line with no date fails", REAL, `${PICO} picomatch soon r\n`, TODAY, false],
    ["a date that isn't real fails", REAL, `${PICO} picomatch 2027-02-30 r\n`, TODAY, false],
    ["an id listed twice fails", REAL, `${PICO} picomatch 2027-01-17 r\n${PICO} picomatch 2027-01-17 r\n`, TODAY, false],
    ["comments and blank lines are fine", REAL, `# why\n\n${PICO} picomatch 2027-01-17 r\n`, TODAY, true],
    ["an npm error report fails", { error: { code: "ENOLOCK", summary: "no lockfile" } }, "", TODAY, false],
    ["a report with no vulnerabilities object fails", { metadata: {} }, "", TODAY, false],
    ["a report that isn't an object fails", [], "", TODAY, false],
    [
      "counted highs with no advisory named fail",
      { vulnerabilities: { z: { severity: "high", via: ["w"] } }, metadata: { vulnerabilities: { high: 1, critical: 0 } } },
      "",
      TODAY,
      false,
    ],
  ];
  for (const [name, r, ign, today, pass] of rows) {
    const f = ok(r, ign, today);
    assert.equal(f.length === 0, pass, `${name}: failures ${JSON.stringify(f)}`);
  }
});

test("the real report holds one advisory, however many packages reach it", () => {
  const { found, problems } = advisories(REAL);
  assert.deepEqual(problems, []);
  assert.equal(found.length, 1);
  assert.equal(found[0].id, PICO);
  assert.equal(found[0].severity, "high");
});

test("one advisory named in two cases is counted once", () => {
  const r = report([{ name: "p", id: PICO, severity: "high", source: 1 }]);
  r.vulnerabilities.q = { severity: "high", via: [{ ...r.vulnerabilities.p.via[0], name: "q", url: `https://github.com/advisories/${PICO.toUpperCase()}` }] };
  const { found } = advisories(r);
  assert.equal(found.length, 1);
  assert.deepEqual([...found[0].packages].sort(), ["p", "q"]);
});

test("an npm error report says it is npm's error", () => {
  assert.match(ok({ error: { code: "ENOLOCK", summary: "no lockfile" } }, "").join("\n"), /npm audit failed: ENOLOCK no lockfile/);
});

test("each failure says what to do", () => {
  assert.match(ok(REAL, "").join("\n"), new RegExp(`high ${PICO}`));
  assert.match(ok(REAL, `${PICO} picomatch 2027-01-17 r\n`, "2027-02-01").join("\n"), /expired on 2027-01-17/);
  assert.match(ok(clean, `${PICO} picomatch 2027-01-17 r\n`).join("\n"), /no longer contains: remove the line/);
});

test("an advisory with a severity the gate does not know fails closed", () => {
  const r = report([{ name: "z", id: "GHSA-zzzz-yyyy-xxxx", severity: "mystery", source: 3 }]);
  const f = ok(r, "");
  assert.equal(f.length, 1);
  assert.match(f[0], /mystery/);
  assert.match(f[0], /not one the gate knows/);
});

test("the ignore list in the repository parses", () => {
  const { problems } = parseIgnore(readFileSync(join(here, "npm-audit-ignore"), "utf8"));
  assert.deepEqual(problems, []);
});

test("the command line: exit codes and --today", () => {
  const dir = mkdtempSync(join(tmpdir(), "npm-audit-"));
  const ign = join(dir, "ignore");
  writeFileSync(ign, `${PICO} picomatch 2027-01-17 r\n`);
  const bad = join(dir, "bad.json");
  writeFileSync(bad, "not json");
  const run = (args, env = {}) => {
    try {
      execFileSync(process.execPath, [join(here, "npm-audit.mjs"), ...args], { encoding: "utf8", stdio: "pipe", env: { ...process.env, ...env } });
      return 0;
    } catch (err) {
      return err.status;
    }
  };
  const fixture = join(here, "npm-audit-fixtures/picomatch-high.json");
  assert.equal(run(["--report", fixture, "--ignore", ign, "--today", TODAY]), 0);
  assert.equal(run(["--report", fixture, "--today", TODAY]), 1);
  assert.equal(run(["--report", fixture, "--ignore", ign, "--today", "2027-01-18"]), 1);
  assert.equal(run(["--report", fixture, "--ignore", ign], { NPM_AUDIT_TODAY: "2027-01-18" }), 1);
  assert.equal(run(["--report", bad, "--ignore", ign, "--today", TODAY]), 1);
  assert.equal(run(["--report", fixture, "--ignore", ign, "--today", "tomorrow"]), 2);

  // With no --report it runs npm: exit 1 with a report is a report; any
  // other exit is a failure, even with valid JSON on stdout.
  const bin = join(dir, "bin");
  execFileSync("mkdir", [bin]);
  const fake = (code) => {
    writeFileSync(join(bin, "npm"), `#!/bin/sh\ncat ${JSON.stringify(fixture)}\nexit ${code}\n`);
    chmodSync(join(bin, "npm"), 0o755);
  };
  const path = { PATH: `${bin}:${process.env.PATH}` };
  fake(1);
  assert.equal(run(["--ignore", ign, "--today", TODAY], path), 0);
  assert.equal(run(["--today", TODAY], path), 1);
  fake(3);
  assert.equal(run(["--ignore", ign, "--today", TODAY], path), 1);
  // The registry is down: npm exits 1 with nothing on stdout. That is
  // not "no findings".
  writeFileSync(join(bin, "npm"), "#!/bin/sh\necho 'npm error network' >&2\nexit 1\n");
  assert.equal(run(["--ignore", ign, "--today", TODAY], path), 1);
  const empty = join(dir, "empty.ignore");
  writeFileSync(empty, "");
  assert.equal(run(["--ignore", empty, "--today", TODAY], path), 1);
});

test("npm audit is bounded by a timeout", () => {
  const dir = mkdtempSync(join(tmpdir(), "npm-audit-timeout-"));
  const bin = join(dir, "bin");
  mkdirSync(bin);
  const npm = join(bin, "npm");
  writeFileSync(npm, "#!/bin/sh\nexec sleep 5\n");
  chmodSync(npm, 0o755);
  const started = Date.now();
  assert.throws(
    () => runAudit({ timeout: 100, env: { ...process.env, PATH: `${bin}:${process.env.PATH}` } }),
    /did not finish within 0\.1s/,
  );
  assert.ok(Date.now() - started < 3000, "the timeout stopped the child quickly");
});
