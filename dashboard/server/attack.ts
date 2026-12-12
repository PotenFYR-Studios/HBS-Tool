import type { Database } from "bun:sqlite";
import type { Hono, MiddlewareHandler } from "hono";
import { collectScope, parseRequestQuery } from "./reports";
import {
  ATTACK_MAPPINGS,
  TACTIC_LABEL,
  TACTIC_ORDER,
  TECHNIQUES,
  techniquesForCheck,
  type AttackTactic,
} from "./attack-map";

// ATT&CK coverage view (README roadmap).
//
// Coverage is *observed* coverage: a technique counts only when a check mapped
// to it appears in a scanned report inside the current scope. There is no
// "we have a rule for it" claim for checks nobody has run - those techniques
// are reported as unobserved, which is the honest state and also the useful
// one (it tells the operator where the catalogue has gaps on their fleet).

export type CoverageStatus = "failing" | "partial" | "covered" | "unobserved";

export type TechniqueCoverage = {
  id: string;
  name: string;
  tactics: AttackTactic[];
  status: CoverageStatus;
  /** Distinct checks mapped to this technique that actually ran. */
  checks: string[];
  hosts: number;
  findings: number;
  nonCompliant: number;
  compliant: number;
  worstSeverity: string | null;
};

export type AttackCoverage = {
  totals: {
    techniques: number;
    failing: number;
    partial: number;
    covered: number;
    unobserved: number;
    mappedChecks: number;
    observedChecks: number;
    unmappedObservedChecks: number;
  };
  tactics: Array<{ tactic: AttackTactic; label: string; techniques: TechniqueCoverage[] }>;
  /** Checks that ran but have no ATT&CK mapping, with how often they appear. */
  unmapped: Array<{ checkId: string; title: string; status: string; count: number; hosts: number }>;
};

type ObservedFinding = {
  checkId: string;
  title: string;
  status: string;
  severity: string;
  hostId: number;
};

const SEVERITY_RANK: Record<string, number> = {
  Critical: 0,
  High: 1,
  Medium: 2,
  Low: 3,
  Informational: 4,
};

export function buildAttackCoverage(findings: readonly ObservedFinding[]): AttackCoverage {
  const perTechnique = new Map<string, TechniqueCoverage & { hostSet: Set<number> }>();
  for (const technique of TECHNIQUES) {
    perTechnique.set(technique.id, {
      id: technique.id,
      name: technique.name,
      tactics: technique.tactics,
      status: "unobserved",
      checks: [],
      hosts: 0,
      findings: 0,
      nonCompliant: 0,
      compliant: 0,
      worstSeverity: null,
      hostSet: new Set<number>(),
    });
  }

  const observedChecks = new Set<string>();
  const unmapped = new Map<string, { checkId: string; title: string; status: string; count: number; hosts: Set<number> }>();

  for (const finding of findings) {
    observedChecks.add(finding.checkId);
    const techniques = techniquesForCheck(finding.checkId);
    if (techniques.length === 0) {
      const entry =
        unmapped.get(finding.checkId) ??
        { checkId: finding.checkId, title: finding.title, status: finding.status, count: 0, hosts: new Set<number>() };
      entry.count += 1;
      entry.hosts.add(finding.hostId);
      // Prefer showing a failing status for the check when any host fails.
      if (finding.status === "NonCompliant") entry.status = "NonCompliant";
      unmapped.set(finding.checkId, entry);
      continue;
    }
    for (const id of techniques) {
      const bucket = perTechnique.get(id);
      if (!bucket) continue;
      if (!bucket.checks.includes(finding.checkId)) bucket.checks.push(finding.checkId);
      bucket.findings += 1;
      if (finding.status === "NonCompliant") bucket.nonCompliant += 1;
      if (finding.status === "Compliant") bucket.compliant += 1;
      bucket.hostSet.add(finding.hostId);
      if (
        finding.status === "NonCompliant" &&
        (bucket.worstSeverity === null ||
          (SEVERITY_RANK[finding.severity] ?? 9) < (SEVERITY_RANK[bucket.worstSeverity] ?? 9))
      ) {
        bucket.worstSeverity = finding.severity;
      }
    }
  }

  const techniques: TechniqueCoverage[] = [...perTechnique.values()].map(({ hostSet, ...rest }) => {
    const hosts = hostSet.size;
    let status: CoverageStatus = "unobserved";
    if (rest.findings > 0) {
      if (rest.nonCompliant > 0) status = rest.compliant > 0 ? "partial" : "failing";
      else status = "covered";
    }
    return { ...rest, hosts, status, checks: [...rest.checks].sort() };
  });

  const byId = new Map(techniques.map((technique) => [technique.id, technique]));
  const tactics = TACTIC_ORDER.map((tactic) => ({
    tactic,
    label: TACTIC_LABEL[tactic],
    techniques: TECHNIQUES.filter((technique) => technique.tactics.includes(tactic))
      .map((technique) => byId.get(technique.id))
      .filter((technique): technique is TechniqueCoverage => !!technique),
  })).filter((group) => group.techniques.length > 0);

  const count = (status: CoverageStatus) => techniques.filter((technique) => technique.status === status).length;

  return {
    totals: {
      techniques: techniques.length,
      failing: count("failing"),
      partial: count("partial"),
      covered: count("covered"),
      unobserved: count("unobserved"),
      mappedChecks: ATTACK_MAPPINGS.length,
      observedChecks: observedChecks.size,
      unmappedObservedChecks: unmapped.size,
    },
    tactics,
    unmapped: [...unmapped.values()]
      .map((entry) => ({
        checkId: entry.checkId,
        title: entry.title,
        status: entry.status,
        count: entry.count,
        hosts: entry.hosts.size,
      }))
      .sort((a, b) => b.count - a.count || a.checkId.localeCompare(b.checkId)),
  };
}

export type AttackAuth = { requireRole: (...roles: string[]) => MiddlewareHandler };

export function registerAttackRoutes(app: Hono<any>, db: Database, auth: AttackAuth): void {
  const read = auth.requireRole("super_admin", "auditor", "viewer");

  app.get("/api/attack/coverage", read, (c) => {
    const parsed = parseRequestQuery(c);
    if (!parsed.ok) return parsed.response;
    const scoped = collectScope(db, parsed.query);
    return c.json(buildAttackCoverage(scoped.findings));
  });

  // The mapping itself, so the UI (and an auditor) can explain a technique.
  app.get("/api/attack/mapping", read, (c) =>
    c.json({
      techniques: TECHNIQUES,
      mappings: ATTACK_MAPPINGS.map((mapping) => ({
        match: mapping.match,
        techniques: mapping.techniques,
      })),
    }),
  );
}
