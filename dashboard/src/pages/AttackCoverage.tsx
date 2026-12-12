import { useEffect, useMemo, useState } from "react";
import { Crosshair, RefreshCw, ShieldAlert, ShieldCheck, ShieldQuestion, ScanSearch } from "lucide-react";
import { api, ApiError } from "../api";
import {
  Badge,
  Button,
  Card,
  CardHeader,
  EmptyState,
  Modal,
  SectionHeader,
  Skeleton,
  Stat,
} from "../components/ui";
import { sanitizeText } from "../components/EvidenceDrawer";
import { ScopeControls, clearScopeKeys } from "../components/ScopeSelector";
import { serializeFilters, type ScopeFilters } from "../filters";
import { useScopeFilters } from "../useScopeFilters";

// ATT&CK coverage (README roadmap). Coverage is observed coverage: a technique
// only lights up when a check mapped to it actually ran on a host in scope.
// Techniques nobody has run are shown as unobserved instead of implied.

type CoverageStatus = "failing" | "partial" | "covered" | "unobserved";

type TechniqueCoverage = {
  id: string;
  name: string;
  tactics: string[];
  status: CoverageStatus;
  checks: string[];
  hosts: number;
  findings: number;
  nonCompliant: number;
  compliant: number;
  worstSeverity: string | null;
};

type AttackCoverage = {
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
  tactics: Array<{ tactic: string; label: string; techniques: TechniqueCoverage[] }>;
  unmapped: Array<{ checkId: string; title: string; status: string; count: number; hosts: number }>;
};

const STATUS_META: Record<CoverageStatus, { label: string; tone: "critical" | "high" | "compliant" | "neutral" }> = {
  failing: { label: "Failing", tone: "critical" },
  partial: { label: "Partial", tone: "high" },
  covered: { label: "Covered", tone: "compliant" },
  unobserved: { label: "Not observed", tone: "neutral" },
};

function errorMessage(error: unknown): string {
  return error instanceof ApiError ? error.message : "Request failed. Please retry.";
}

export function AttackCoverage() {
  const { filters, toggle } = useScopeFilters();
  const [coverage, setCoverage] = useState<AttackCoverage | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<TechniqueCoverage | null>(null);
  const [showUnobserved, setShowUnobserved] = useState(false);
  const [reloadKey, setReloadKey] = useState(0);

  useEffect(() => {
    let alive = true;
    setLoading(true);
    const query = serializeFilters(filters);
    api
      .raw<AttackCoverage>("GET", `/api/attack/coverage${query ? `?${query}` : ""}`)
      .then((response) => {
        if (!alive) return;
        setCoverage(response);
        setError(null);
      })
      .catch((err) => {
        if (alive) setError(errorMessage(err));
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [filters, reloadKey]);

  const tactics = useMemo(() => {
    if (!coverage) return [];
    if (showUnobserved) return coverage.tactics;
    return coverage.tactics
      .map((group) => ({
        ...group,
        techniques: group.techniques.filter((technique) => technique.status !== "unobserved"),
      }))
      .filter((group) => group.techniques.length > 0);
  }, [coverage, showUnobserved]);

  return (
    <section className="flex flex-col gap-5">
      <SectionHeader
        eyebrow="Analyze"
        title="ATT&CK coverage"
        description="Which attacker techniques this fleet's checks actually observe - and where they are failing."
        icon={Crosshair}
        actions={
          <Button variant="ghost" size="sm" onClick={() => setReloadKey((key) => key + 1)}>
            <RefreshCw aria-hidden />
            Refresh
          </Button>
        }
      />

      <ScopeControls filters={filters as ScopeFilters} onToggle={toggle} onClearScope={() => clearScopeKeys(filters as ScopeFilters)} />

      {error ? <p className="text-sm text-critical">{error}</p> : null}

      {loading && !coverage ? (
        <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
          <Skeleton className="h-24" />
          <Skeleton className="h-24" />
          <Skeleton className="h-24" />
          <Skeleton className="h-24" />
        </div>
      ) : coverage ? (
        <>
          <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
            <Stat
              label="Techniques failing"
              value={coverage.totals.failing + coverage.totals.partial}
              icon={ShieldAlert}
              tone={coverage.totals.failing > 0 ? "critical" : "default"}
              hint={`${coverage.totals.failing} failing · ${coverage.totals.partial} partial`}
            />
            <Stat
              label="Techniques covered"
              value={coverage.totals.covered}
              icon={ShieldCheck}
              tone="ok"
              hint="every observed check compliant"
            />
            <Stat
              label="Not observed"
              value={coverage.totals.unobserved}
              icon={ShieldQuestion}
              hint="no mapped check has run in scope"
            />
            <Stat
              label="Unmapped checks"
              value={coverage.totals.unmappedObservedChecks}
              icon={ScanSearch}
              hint={`${coverage.totals.observedChecks} checks observed`}
            />
          </div>

          <div className="flex items-center gap-2">
            <Button variant={showUnobserved ? "secondary" : "ghost"} size="sm" onClick={() => setShowUnobserved((value) => !value)}>
              {showUnobserved ? "Hide unobserved techniques" : "Show unobserved techniques"}
            </Button>
          </div>

          {tactics.length === 0 ? (
            <EmptyState
              icon={Crosshair}
              title="No ATT&CK-mapped checks in scope"
              detail="Run a scan, or widen the scope to a campaign with reports."
            />
          ) : (
            <div className="flex flex-col gap-4">
              {tactics.map((group) => (
                <Card key={group.tactic}>
                  <CardHeader
                    title={group.label}
                    description={`${group.techniques.length} technique${group.techniques.length === 1 ? "" : "s"}`}
                  />
                  <div className="grid grid-cols-1 gap-3 p-4 md:grid-cols-2 xl:grid-cols-3">
                    {group.techniques.map((technique) => {
                      const meta = STATUS_META[technique.status];
                      return (
                        <button
                          key={`${group.tactic}:${technique.id}`}
                          type="button"
                          onClick={() => setSelected(technique)}
                          className="flex flex-col gap-2 rounded-control border border-hairline bg-surface-raised p-3 text-left transition hover:border-accent/40"
                        >
                          <div className="flex items-start justify-between gap-2">
                            <span className="font-mono text-2xs text-ink-muted">{technique.id}</span>
                            <Badge tone={meta.tone}>{meta.label}</Badge>
                          </div>
                          <span className="text-sm font-medium leading-snug text-ink">{technique.name}</span>
                          <div className="flex flex-wrap items-center gap-1.5 text-2xs text-ink-muted">
                            <span>{technique.checks.length} checks</span>
                            <span aria-hidden>·</span>
                            <span>{technique.hosts} hosts</span>
                            {technique.nonCompliant > 0 ? (
                              <>
                                <span aria-hidden>·</span>
                                <span className="text-critical">{technique.nonCompliant} failing</span>
                              </>
                            ) : null}
                          </div>
                        </button>
                      );
                    })}
                  </div>
                </Card>
              ))}
            </div>
          )}

          {coverage.unmapped.length > 0 ? (
            <Card>
              <CardHeader
                title="Checks without an ATT&CK mapping"
                description="Inventory and availability checks that deliberately map to no technique."
                actions={<Badge tone="neutral">{coverage.unmapped.length}</Badge>}
              />
              <div className="flex flex-wrap gap-1.5 p-4">
                {coverage.unmapped.map((entry) => (
                  <span
                    key={entry.checkId}
                    className="rounded bg-surface-sunken px-2 py-1 font-mono text-2xs text-ink-muted"
                    title={`${entry.title} (${entry.hosts} hosts)`}
                  >
                    {sanitizeText(entry.checkId)}
                  </span>
                ))}
              </div>
            </Card>
          ) : null}

          <Modal open={!!selected} onClose={() => setSelected(null)} title={selected ? `${selected.id} - ${selected.name}` : ""}>
            {selected ? (
              <div className="flex flex-col gap-3 text-sm">
                <p className="text-ink-muted">
                  {STATUS_META[selected.status].label} across {selected.hosts} host{selected.hosts === 1 ? "" : "s"};{" "}
                  {selected.findings} observations, {selected.nonCompliant} failing.
                </p>
                <div className="flex flex-col gap-1">
                  <span className="text-2xs uppercase tracking-wide text-ink-muted">Mapped checks observed</span>
                  {selected.checks.length === 0 ? (
                    <span className="text-ink-muted">None of the mapped checks ran in this scope.</span>
                  ) : (
                    <div className="flex flex-wrap gap-1.5">
                      {selected.checks.map((checkId) => (
                        <code key={checkId} className="rounded bg-surface-sunken px-1.5 py-0.5 font-mono text-2xs text-ink">
                          {checkId}
                        </code>
                      ))}
                    </div>
                  )}
                </div>
                <div className="flex flex-col gap-1">
                  <span className="text-2xs uppercase tracking-wide text-ink-muted">Tactics</span>
                  <div className="flex flex-wrap gap-1.5">
                    {selected.tactics.map((tactic) => (
                      <Badge key={tactic} tone="accent">
                        {tactic}
                      </Badge>
                    ))}
                  </div>
                </div>
              </div>
            ) : null}
          </Modal>
        </>
      ) : null}
    </section>
  );
}
