import { QueryClient, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  createRootRoute,
  createRoute,
  createRouter,
  Link,
  Outlet,
  redirect,
  useRouterState,
} from "@tanstack/react-router";
import { ApiError, fetchSession } from "./api";
import { ApprovalDetailPage } from "./ApprovalDetailPage";
import { ApprovalsPage } from "./ApprovalsPage";
import { type LiveState, useLive } from "./live";
import { OAuthPage } from "./OAuthPage";
import { parseWorkSearch } from "./tasks";
import { WorkPage } from "./WorkPage";

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 30_000,
      // A refusal does not change on retry; a dropped connection might.
      retry: (count, error) => !(error instanceof ApiError && error.status < 500) && count < 2,
    },
  },
});

/** Pages still served by the classic interface. */
const CLASSIC = [
  ["Plans", "/ui/plans"],
  ["Agents", "/ui/agents"],
  ["Messages", "/ui/messages"],
  ["Runs", "/ui/runs"],
  ["Routines", "/ui/routines"],
  ["Costs", "/ui/costs"],
  ["Memory", "/ui/memory"],
  ["Knowledge", "/ui/kg"],
  ["Activity", "/ui/activity"],
] as const;

const LIVE_LABEL: Record<LiveState, string> = {
  connecting: "Connecting…",
  live: "Live",
  offline: "Not live. Reload to reconnect.",
  "signed-out": "Signed out",
};

function Shell() {
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  const onApprovals = pathname === "/approvals" || pathname.startsWith("/approvals/");
  const live = useLive(useQueryClient(), !onApprovals);
  const session = useQuery({ queryKey: ["session"], queryFn: ({ signal }) => fetchSession(signal) });
  const next = encodeURIComponent(window.location.pathname + window.location.search);
  return (
    <div className="min-h-dvh md:grid md:grid-cols-[13rem_minmax(0,1fr)]">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:z-20 focus:bg-raised focus:p-3">
        Skip to content
      </a>
      <nav aria-label="Main" className="border-line bg-surface p-3 max-md:border-b md:border-r">
        <p className="m-0 px-3 py-2 font-semibold">Control Center</p>
        <ul className="flex gap-1 max-md:overflow-x-auto md:flex-col">
          <li>
            <Link to="/approvals" className="nav-item" activeProps={{ className: "nav-item-active" }}>
              Approvals
            </Link>
          </li>
          <li>
            <Link to="/work" className="nav-item" activeProps={{ className: "nav-item-active" }}>
              Work
            </Link>
          </li>
          <li>
            <Link to="/sign-ins" className="nav-item" activeProps={{ className: "nav-item-active" }}>
              OAuth sign-ins
            </Link>
          </li>
          {CLASSIC.map(([label, href]) => (
            <li key={href}>
              <a href={href} className="nav-item">
                {label}
              </a>
            </li>
          ))}
        </ul>
      </nav>
      <div className="min-w-0">
        <header className="flex flex-wrap items-center justify-end gap-4 border-b border-line px-5 py-3 text-sm text-muted">
          {!onApprovals && (
            <span role="status" className={live === "live" ? "text-ok" : live === "connecting" ? "" : "text-warn"}>
              {LIVE_LABEL[live]}
            </span>
          )}
          {!onApprovals && live === "signed-out" ? (
            <a href={`/login?next=${next}`}>Sign in</a>
          ) : (
            <span>{session.data?.identity}</span>
          )}
        </header>
        <main id="main" tabIndex={-1} className="p-5 outline-none">
          <Outlet />
        </main>
      </div>
    </div>
  );
}

const rootRoute = createRootRoute({
  component: Shell,
  notFoundComponent: () => (
    <p>
      There is no page here. <Link to="/work">Go to Work</Link>
    </p>
  ),
});

const indexRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/",
  beforeLoad: () => {
    throw redirect({ to: "/work" });
  },
});

export const workRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/work",
  validateSearch: parseWorkSearch,
  component: function Work() {
    const navigate = workRoute.useNavigate();
    return (
      <WorkPage
        search={workRoute.useSearch()}
        // Each change adds a history entry unless the caller passes `replace`.
        onSearch={(patch, replace) =>
          void navigate({ search: (old) => parseWorkSearch({ ...old, ...patch }), replace: replace ?? false })
        }
      />
    );
  },
});

export const approvalsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/approvals",
  component: ApprovalsPage,
});

export const approvalDetailRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/approvals/$id",
  component: function ApprovalDetail() {
    const { id } = approvalDetailRoute.useParams();
    return <ApprovalDetailPage key={id} id={id} />;
  },
});

export const oauthRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/sign-ins",
  component: OAuthPage,
});

export const router = createRouter({
  routeTree: rootRoute.addChildren([indexRoute, approvalsRoute, approvalDetailRoute, workRoute, oauthRoute]),
  basepath: "/ui/app",
});

declare module "@tanstack/react-router" {
  interface Register {
    router: typeof router;
  }
}
