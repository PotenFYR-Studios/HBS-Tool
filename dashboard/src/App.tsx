import { Suspense, lazy, useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { FolderKanban, LayoutDashboard, Network, Server } from "lucide-react";
import { api } from "./api";
import { Layout } from "./components/Layout";
import { Toaster } from "./components/Toaster";
import type { BreadcrumbItem } from "./components/ui";
import { Login } from "./pages/Login";
import { Setup } from "./pages/Setup";
import { navItem, routeLabel, type RouteKey } from "./routes";

/**
 * Route-level code splitting.
 *
 * This console is a state machine over `RouteKey` rather than a router, so every
 * page used to be a static import: a single bundle containing all 20 pages, the
 * chart library and every table renderer, which the login screen downloaded in
 * full before it could draw a password field. Each page is now its own chunk,
 * fetched the first time its route is opened; after that it is cached.
 *
 * Login and Setup stay eager on purpose. They render before any route exists,
 * so splitting them would add a second round trip to the very first paint an
 * operator sees, which is the one moment a spinner is least welcome.
 */
const AdminHub = lazy(async () => ({ default: (await import("./pages/AdminHub")).AdminHub }));
const AttackCoverage = lazy(async () => ({ default: (await import("./pages/AttackCoverage")).AttackCoverage }));
const AssetInventory = lazy(async () => ({ default: (await import("./pages/AssetInventory")).AssetInventory }));
const AgentActions = lazy(async () => ({ default: (await import("./pages/AgentActions")).AgentActions }));
const AttackSurface = lazy(async () => ({ default: (await import("./pages/AttackSurface")).AttackSurface }));
const CampaignDetail = lazy(async () => ({ default: (await import("./pages/CampaignDetail")).CampaignDetail }));
const Campaigns = lazy(async () => ({ default: (await import("./pages/Campaigns")).Campaigns }));
const CheckDetail = lazy(async () => ({ default: (await import("./pages/CheckDetail")).CheckDetail }));
const Diff = lazy(async () => ({ default: (await import("./pages/Diff")).Diff }));
const Downloads = lazy(async () => ({ default: (await import("./pages/Downloads")).Downloads }));
const Executive = lazy(async () => ({ default: (await import("./pages/Executive")).Executive }));
const Findings = lazy(async () => ({ default: (await import("./pages/Findings")).Findings }));
const HostDetail = lazy(async () => ({ default: (await import("./pages/HostDetail")).HostDetail }));
const Locations = lazy(async () => ({ default: (await import("./pages/Locations")).Locations }));
const NetworkDeviceDetail = lazy(async () => ({ default: (await import("./pages/NetworkDeviceDetail")).NetworkDeviceDetail }));
const NetworkReportDetail = lazy(async () => ({ default: (await import("./pages/NetworkReportDetail")).NetworkReportDetail }));
const Overview = lazy(async () => ({ default: (await import("./pages/Overview")).Overview }));
const Remediation = lazy(async () => ({ default: (await import("./pages/Remediation")).Remediation }));
const ReportDetail = lazy(async () => ({ default: (await import("./pages/ReportDetail")).ReportDetail }));
const SlaBoard = lazy(async () => ({ default: (await import("./pages/SlaBoard")).SlaBoard }));
const Standards = lazy(async () => ({ default: (await import("./pages/Standards")).Standards }));
const Telemetry = lazy(async () => ({ default: (await import("./pages/Telemetry")).Telemetry }));
const Treatment = lazy(async () => ({ default: (await import("./pages/Treatment")).Treatment }));
import { LiveEventsProvider } from "./useLiveEvents";
import type { AuthUser } from "./types";

/** Placeholder while a route chunk is in flight, sized so the layout does not jump. */
/**
 * Suspense fallback for the lazy routes.
 *
 * Route chunks are small and cached after the first visit, so the fetch
 * normally resolves inside a frame or two. Rendering a spinner immediately
 * meant *every* navigation flashed one, including ones with nothing to wait
 * for - the indicator became noise. It now waits before appearing, so fast
 * navigations look instant and the spinner is reserved for a genuine wait.
 * The reserved height keeps the page from collapsing and springing back
 * while it is blank.
 */
export function PageFallback() {
  const [waited, setWaited] = useState(false);

  useEffect(() => {
    const timer = setTimeout(() => setWaited(true), 200);
    return () => clearTimeout(timer);
  }, []);

  if (!waited) return <div className="min-h-[280px]" aria-busy="true" />;

  return (
    <div className="flex min-h-[280px] items-center justify-center" role="status" aria-live="polite">
      <span
        className="h-5 w-5 animate-spin rounded-full border-2 border-hairline border-t-accent"
        aria-hidden
      />
      <span className="sr-only">Loading page…</span>
    </div>
  );
}


/** Route keys reachable by `?tab=`. `compare` is deep-linked, never in the nav. */
const URL_ROUTES = new Set<string>([
  "overview",
  "campaigns",
  "locations",
  "findings",
  "remediation",
  "treatment",
  "telemetry",
  "standards",
  "executive",
  "admin",
  "sla",
  "attack",
  "surface",
  "compare",
]);

type UrlRoute = { route: RouteKey; section: string | null; base: number | null; target: number | null };

/**
 * Read the route out of the URL so a console URL is shareable: `?tab=admin&section=keys`,
 * `?severity=Critical` (a filtered findings link) and `?scope=report&reportId=7`
 * (report comparison against the previous scan of that host).
 */
function routeFromUrl(search: string): UrlRoute {
  const params = new URLSearchParams(search.startsWith("?") ? search.slice(1) : search);
  const tab = params.get("tab");
  const section = params.get("section");
  const reportId = Number(params.get("reportId"));
  const against = Number(params.get("against") ?? params.get("target"));
  const base = Number.isSafeInteger(reportId) && reportId > 0 ? reportId : null;
  const target = Number.isSafeInteger(against) && against > 0 ? against : null;

  if (tab === "compare" || (base !== null && params.get("scope") === "report")) {
    return { route: base !== null ? "compare" : "overview", section, base, target };
  }
  if (tab && URL_ROUTES.has(tab)) return { route: tab as RouteKey, section, base, target };
  // A link carrying filters but no tab opens the explorer they filter.
  const hasFilter = [...params.keys()].some((key) => key !== "section");
  return { route: hasFilter ? "findings" : "overview", section, base, target };
}

type Phase = "loading" | "setup" | "login" | "ready";

export function App() {
  const [phase, setPhase] = useState<Phase>("loading");
  const [user, setUser] = useState<AuthUser | null>(null);
  const [route, setRoute] = useState<RouteKey>("overview");

  const [campaignId, setCampaignId] = useState<number | null>(null);
  const [locationId, setLocationId] = useState<number | null>(null);
  const [hostId, setHostId] = useState<number | null>(null);
  const [reportId, setReportId] = useState<number | null>(null);
  const [checkId, setCheckId] = useState<string | null>(null);
  const [networkDeviceId, setNetworkDeviceId] = useState<number | null>(null);
  const [networkReportId, setNetworkReportId] = useState<number | null>(null);

  const initialUrl = useMemo(() => routeFromUrl(typeof window === "undefined" ? "" : window.location.search), []);
  const [adminSection, setAdminSection] = useState<string | null>(initialUrl.section);
  const [compareBase, setCompareBase] = useState<number | null>(initialUrl.base);
  const [compareTarget, setCompareTarget] = useState<number | null>(initialUrl.target);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const apply = () => {
      const next = routeFromUrl(window.location.search);
      setRoute(next.route);
      setAdminSection(next.section);
      setCompareBase(next.base);
      setCompareTarget(next.target);
    };
    apply();
    window.addEventListener("popstate", apply);
    return () => window.removeEventListener("popstate", apply);
  }, []);

  useEffect(() => {
    let alive = true;
    api
      .authStatus()
      .then((status) => {
        if (!alive) return;
        if (!status.initialized) setPhase("setup");
        else if (status.user) {
          setUser(status.user);
          setPhase("ready");
        } else setPhase("login");
      })
      .catch(() => alive && setPhase("login"));
    return () => {
      alive = false;
    };
  }, []);

  const resetSelection = useCallback(() => {
    setLocationId(null);
    setHostId(null);
    setReportId(null);
    setCheckId(null);
    setNetworkDeviceId(null);
    setNetworkReportId(null);
  }, []);

  const navigate = useCallback(
    (next: RouteKey) => {
      setRoute(next);
      setCampaignId(null);
      resetSelection();
      setCompareBase(null);
      setCompareTarget(null);
      const url =
        next === "overview" ? window.location.pathname : `${window.location.pathname}?tab=${next}`;
      window.history.pushState({}, "", url);
    },
    [resetSelection],
  );

  /** Chart drill-down: publish the exact canonical query and open Findings. */
  const drilldown = useCallback(
    (query: string) => {
      const url = query ? `${window.location.pathname}?${query}` : window.location.pathname;
      window.history.pushState({}, "", url);
      window.dispatchEvent(new PopStateEvent("popstate"));
      setRoute("findings");
      setCampaignId(null);
      resetSelection();
    },
    [resetSelection],
  );

  /** Open a report from the live-activity feed. */
  const openReport = useCallback(
    (reportId: number) => {
      setRoute("campaigns");
      resetSelection();
      setReportId(reportId);
    },
    [resetSelection],
  );

  /** Open a host from the live-activity feed. */
  const openHost = useCallback(
    (hostId: number) => {
      setRoute("locations");
      resetSelection();
      setHostId(hostId);
    },
    [resetSelection],
  );

  /** Open a reviewed network device from the live-activity feed. */
  const openNetworkDevice = useCallback(
    (deviceId: number) => {
      setRoute("locations");
      resetSelection();
      setNetworkDeviceId(deviceId);
    },
    [resetSelection],
  );

  /** Open a campaign from the command palette. */
  const openCampaign = useCallback(
    (campaignId: number) => {
      setRoute("campaigns");
      resetSelection();
      setCampaignId(campaignId);
    },
    [resetSelection],
  );

  const authed = useCallback((next: AuthUser) => {
    setUser(next);
    setPhase("ready");
  }, []);

  const logout = useCallback(async () => {
    try {
      await api.logout();
    } finally {
      setUser(null);
      setPhase("login");
    }
  }, []);

  const breadcrumbs = useMemo<BreadcrumbItem[]>(() => {
    const items: BreadcrumbItem[] = [
      { label: "Console", icon: LayoutDashboard, onClick: () => navigate("overview") },
    ];
    if (campaignId !== null) {
      items.push({
        label: `Campaign #${campaignId}`,
        icon: FolderKanban,
        onClick: () => {
          setLocationId(null);
          setHostId(null);
          setReportId(null);
          setCheckId(null);
          setNetworkDeviceId(null);
          setNetworkReportId(null);
        },
      });
    }
    if (networkDeviceId !== null) {
      items.push({
        label: `Device #${networkDeviceId}`,
        icon: Network,
        onClick: () => setNetworkReportId(null),
      });
    }
    if (networkReportId !== null) {
      items.push({ label: `Network report #${networkReportId}` });
    }
    if (hostId !== null) {
      items.push({
        label: `Host #${hostId}`,
        icon: Server,
        onClick: () => {
          setReportId(null);
          setCheckId(null);
        },
      });
    }
    if (reportId !== null) {
      items.push({ label: `Report #${reportId}`, onClick: () => setCheckId(null) });
    }
    if (checkId !== null) {
      items.push({ label: `Check ${checkId}` });
    }
    items.push({ label: routeLabel(route), icon: navItem(route)?.icon });
    return items;
  }, [campaignId, hostId, reportId, checkId, networkDeviceId, networkReportId, route, navigate]);

  function workspace(): ReactNode {
    if (!user) return null;
    const canWrite = user.role === "super_admin" || user.role === "auditor";
    if (route === "overview") return <Overview onDrilldown={drilldown} onNavigate={navigate} />;
    if (route === "executive") return <Executive onDrilldown={drilldown} />;
    if (route === "remediation") return <Remediation onDrilldown={drilldown} />;
    if (route === "findings") return <Findings role={user.role} />;
    if (route === "treatment") return <Treatment />;
    if (route === "sla")
      return (
        <SlaBoard
          onOpenFinding={(reportId, checkId) => {
            openReport(reportId);
            setCheckId(checkId);
          }}
        />
      );
    if (route === "attack") return <AttackCoverage />;
    if (route === "surface") return <AttackSurface />;
    if (route === "assets") return <AssetInventory />;
    if (route === "actions") return <AgentActions />;
    if (route === "telemetry") return <Telemetry />;
    if (route === "standards") return <Standards onDrilldown={drilldown} onNavigate={navigate} />;
    if (route === "admin") return <AdminHub role={user.role} initialSection={adminSection} />;

    if (route === "compare") {
      if (compareBase === null) return <Overview onDrilldown={drilldown} onNavigate={navigate} />;
      return (
        <Diff
          baseReportId={compareBase}
          targetReportId={compareTarget}
          onBack={() => navigate("overview")}
          onOpenCheck={(checkId) => {
            setReportId(compareBase);
            setCheckId(checkId);
            setRoute("campaigns");
          }}
        />
      );
    }

    if (route === "locations") {
      if (networkReportId !== null) {
        return (
          <NetworkReportDetail
            reportId={networkReportId}
            canEdit={canWrite}
            onBack={() => setNetworkReportId(null)}
            onOpenDevice={(id) => {
              setNetworkReportId(null);
              setNetworkDeviceId(id);
            }}
          />
        );
      }
      if (networkDeviceId !== null) {
        return (
          <NetworkDeviceDetail
            deviceId={networkDeviceId}
            canEdit={canWrite}
            canDelete={user.role === "super_admin"}
            onBack={() => setNetworkDeviceId(null)}
            onOpenReport={(id) => setNetworkReportId(id)}
          />
        );
      }
      if (hostId !== null) return <HostDetail hostId={hostId} onBack={() => setHostId(null)} />;
      if (campaignId === null) return <Campaigns onOpen={setCampaignId} />;
      return (
        <Locations
          campaignId={campaignId}
          role={user.role}
          onOpenHost={setHostId}
          onOpenDownloads={(id) => setLocationId(id)}
          onOpenNetworkDevice={setNetworkDeviceId}
        />
      );
    }

    // route === "campaigns"
    if (networkReportId !== null) {
      return (
        <NetworkReportDetail
          reportId={networkReportId}
          canEdit={canWrite}
          onBack={() => setNetworkReportId(null)}
          onOpenDevice={(id) => {
            setNetworkReportId(null);
            setNetworkDeviceId(id);
          }}
        />
      );
    }
    if (networkDeviceId !== null) {
      return (
        <NetworkDeviceDetail
          deviceId={networkDeviceId}
          canEdit={canWrite}
          canDelete={user.role === "super_admin"}
          onBack={() => setNetworkDeviceId(null)}
          onOpenReport={(id) => setNetworkReportId(id)}
        />
      );
    }
    if (checkId !== null) {
      return (
        <CheckDetail checkId={checkId} onBack={() => setCheckId(null)} onOpenReport={(id) => setReportId(id)} />
      );
    }
    if (reportId !== null) {
      return (
        <ReportDetail reportId={reportId} onBack={() => setReportId(null)} onOpenCheck={(id) => setCheckId(id)} />
      );
    }
    if (hostId !== null) return <HostDetail hostId={hostId} onBack={() => setHostId(null)} />;
    if (campaignId !== null && locationId !== null) {
      return <Downloads campaignId={campaignId} locationId={locationId} onBack={() => setLocationId(null)} />;
    }
    if (campaignId !== null) {
      return (
        <CampaignDetail
          campaignId={campaignId}
          role={user.role}
          onBack={() => setCampaignId(null)}
          onOpenHost={setHostId}
          onOpenDownloads={(id) => setLocationId(id)}
          onOpenNetworkDevice={setNetworkDeviceId}
          onDrilldown={drilldown}
        />
      );
    }
    return <Campaigns onOpen={setCampaignId} />;
  }

  let content: ReactNode;
  if (phase === "loading") {
    content = (
      <div className="flex min-h-screen items-center justify-center bg-canvas" role="status" aria-live="polite">
        <span className="h-6 w-6 animate-spin rounded-full border-2 border-hairline border-t-accent" aria-hidden />
        <span className="sr-only">Loading console…</span>
      </div>
    );
  } else if (phase === "setup") {
    content = <Setup onAuthed={authed} />;
  } else if (phase === "login" || !user) {
    content = <Login onAuthed={authed} />;
  } else {
    content = (
      <LiveEventsProvider>
        <Layout
          user={user}
          route={route}
          onNavigate={navigate}
          onDrilldown={drilldown}
          onLogout={logout}
          onOpenReport={openReport}
          onOpenHost={openHost}
          onOpenNetworkDevice={openNetworkDevice}
          onOpenCampaign={openCampaign}
          breadcrumbs={breadcrumbs}
        >
          {/* Keeps the chrome stable while a route chunk arrives. */}
          <Suspense fallback={<PageFallback />}>{workspace()}</Suspense>
        </Layout>
      </LiveEventsProvider>
    );
  }

  return <Toaster>{content}</Toaster>;
}
