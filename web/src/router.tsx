import { MutationCache, QueryCache, QueryClient, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  createRootRoute,
  createRoute,
  createRouter,
  Link,
  Outlet,
  redirect,
  type RouterHistory,
  useRouterState,
} from "@tanstack/react-router";
import { useEffect } from "react";
import { type ActivitySearch, parseActivitySearch, validateActivitySearch } from "./activity";
import { ActivityPage } from "./ActivityPage";
import { AgentsPage } from "./AgentsPage";
import { type AgentsSearch, parseAgentsSearch, validateAgentsSearch } from "./agents";
import { ApiError, fetchSession, type Session } from "./api";
import { resetApprovalsCache } from "./approvals";
import { ApprovalDetailPage } from "./ApprovalDetailPage";
import { ApprovalsPage } from "./ApprovalsPage";
import { clearSignedOutCache } from "./authCache";
import { ComputationDetailPage } from "./ComputationDetailPage";
import {
  type ComputationsSearch,
  parseComputationsSearch,
  validateComputationsSearch,
} from "./computations";
import { ComputationsPage } from "./ComputationsPage";
import {
  type MessagesSearch,
  type PlansSearch,
  parseMessagesSearch,
  parsePlansSearch,
  validateMessagesSearch,
  validatePlansSearch,
} from "./coord";
import { type CostsSearch, parseCostsSearch, validateCostsSearch } from "./costs";
import { CostsPage } from "./CostsPage";
import { DelegationDetailPage } from "./DelegationDetailPage";
import {
  type KgEntitySearch,
  type KgGraphSearch,
  type KgIndexSearch,
  parseKgEntitySearch,
  parseKgGraphSearch,
  parseKgIndexSearch,
  validateKgEntitySearch,
  validateKgGraphSearch,
  validateKgIndexSearch,
} from "./kg";
import { KgEntityPage } from "./KgEntityPage";
import { KgGraphPage } from "./KgGraphPage";
import { KgIndexPage } from "./KgIndexPage";
import { KgReviewPage } from "./KgReviewPage";
import { type LiveState, useLive } from "./live";
import { type MemorySearch, parseMemorySearch, validateMemorySearch } from "./memory";
import { MemoryNotePage } from "./MemoryNotePage";
import { MemoryPage } from "./MemoryPage";
import { MessagesPage } from "./MessagesPage";
import { OAuthPage } from "./OAuthPage";
import { PlanDetailPage } from "./PlanDetailPage";
import { PlansPage } from "./PlansPage";
import { RoutinesPage } from "./RoutinesPage";
import { RunDetailPage } from "./RunDetailPage";
import { parseRunsSearch, type RunsSearch, validateRunsSearch } from "./runs";
import { RunsPage } from "./RunsPage";
import { parseWorkSearch, type WorkSearch } from "./tasks";
import { WorkPage } from "./WorkPage";

export { clearSignedOutCache } from "./authCache";

export function createQueryClient(options?: { retry?: boolean }): QueryClient {
  let client: QueryClient;
  const onAuthError = (error: unknown) => {
    if (error instanceof ApiError && error.status === 401) {
      clearSignedOutCache(client);
    }
  };
  client = new QueryClient({
    queryCache: new QueryCache({ onError: onAuthError }),
    mutationCache: new MutationCache({ onError: onAuthError }),
    defaultOptions: {
      queries: {
        staleTime: 30_000,
        // A refusal does not change on retry; a dropped connection might.
        retry:
          options?.retry === false
            ? false
            : (count, error) => !(error instanceof ApiError && error.status < 500) && count < 2,
      },
    },
  });
  return client;
}

export const queryClient = createQueryClient();

/** Pages still served only by the classic interface (now empty: 100% React Control Center nav). */
const CLASSIC: readonly (readonly [string, string])[] = [];

const LIVE_LABEL: Record<LiveState, string> = {
  connecting: "Connecting…",
  live: "Live",
  offline: "Not live. Reload to reconnect.",
  "signed-out": "Signed out",
};

function Shell() {
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  const onWork = pathname === "/work" || pathname.startsWith("/work/");
  const client = useQueryClient();
  const live = useLive(client, onWork);
  const session = useQuery<Session | null>({
    queryKey: ["session"],
    queryFn: ({ signal }) => fetchSession(signal),
    refetchOnWindowFocus: "always",
  });
  const next = encodeURIComponent(window.location.pathname + window.location.search);
  const sessionUnauthorized =
    session.data === null ||
    (session.error instanceof ApiError && session.error.status === 401) ||
    (onWork && live === "signed-out");
  const sessionSignedOut =
    sessionUnauthorized || session.data?.auth === "none" || session.data?.verified === false;
  const signedOut = sessionSignedOut;
  const canSignOut =
    !signedOut && session.data?.auth === "cookie" && Boolean(session.data.csrf_token);

  // Drop any remaining non-session entries once the signed-out state unmounts <Outlet />.
  useEffect(() => {
    if (!sessionUnauthorized) return;
    resetApprovalsCache();
    void client.cancelQueries({ predicate: (query) => query.queryKey[0] !== "session" });
    client.removeQueries({ predicate: (query) => query.queryKey[0] !== "session" });
  }, [client, sessionUnauthorized]);

  // Refetch session on window focus as well as visibilitychange so side-by-side windows
  // also drop loaded data promptly after sign-out in another window.
  useEffect(() => {
    const onFocus = () => {
      void client.invalidateQueries({ queryKey: ["session"] });
    };
    window.addEventListener("focus", onFocus);
    return () => window.removeEventListener("focus", onFocus);
  }, [client]);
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
              Needs you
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
          <li>
            <Link to="/plans" className="nav-item" activeProps={{ className: "nav-item-active" }}>
              Plans
            </Link>
          </li>
          <li>
            <Link to="/agents" className="nav-item" activeProps={{ className: "nav-item-active" }}>
              Agents
            </Link>
          </li>
          <li>
            <Link to="/messages" className="nav-item" activeProps={{ className: "nav-item-active" }}>
              Messages
            </Link>
          </li>
          <li>
            <Link to="/runs" className="nav-item" activeProps={{ className: "nav-item-active" }}>
              Runs
            </Link>
          </li>
          <li>
            <Link to="/routines" className="nav-item" activeProps={{ className: "nav-item-active" }}>
              Routines
            </Link>
          </li>
          <li>
            <Link to="/costs" className="nav-item" activeProps={{ className: "nav-item-active" }}>
              Costs
            </Link>
          </li>
          <li>
            <Link to="/memory" className="nav-item" activeProps={{ className: "nav-item-active" }}>
              Memory
            </Link>
          </li>
          <li>
            <Link
              to="/computations"
              className="nav-item"
              activeProps={{ className: "nav-item-active" }}
            >
              Computations
            </Link>
          </li>
          <li>
            <Link
              to="/activity"
              className="nav-item"
              activeProps={{ className: "nav-item-active" }}
            >
              Activity
            </Link>
          </li>
          <li>
            <Link
              to="/kg"
              className="nav-item"
              activeProps={{ className: "nav-item-active" }}
            >
              Knowledge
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
          {onWork && (
            <span role="status" className={live === "live" ? "text-ok" : live === "connecting" ? "" : "text-warn"}>
              {LIVE_LABEL[live]}
            </span>
          )}
          {signedOut ? (
            <>
              {session.data?.identity && !(onWork && live === "signed-out") && (
                <span>{session.data.identity}</span>
              )}
              <a href={`/login?next=${next}`}>Sign in</a>
            </>
          ) : (
            <>
              {session.data?.identity && <span>{session.data.identity}</span>}
              {canSignOut && session.data?.csrf_token && (
                <form method="post" action="/logout" className="inline">
                  <input type="hidden" name="csrf" value={session.data.csrf_token} />
                  <button
                    type="submit"
                    className="cursor-pointer border-0 bg-transparent p-0 text-link underline"
                  >
                    Sign out
                  </button>
                </form>
              )}
            </>
          )}
        </header>
        <main id="main" tabIndex={-1} className="p-5 outline-none">
          {sessionUnauthorized ? (
            <section role="alert" className="panel max-w-lg">
              <h1 className="m-0 text-lg font-semibold">Signed out</h1>
              <p className="mt-2 text-sm text-muted">
                Your session ended. Loaded data has been cleared from this tab.
              </p>
              <p className="mt-3 text-sm">
                <a href={`/login?next=${next}`}>Sign in</a>
              </p>
            </section>
          ) : (
            <Outlet />
          )}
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
  validateSearch: (raw: Record<string, unknown>): WorkSearch => {
    const parsed = parseWorkSearch(raw);
    return {
      status: parsed.status,
      project: parsed.project,
      priority: parsed.priority,
      q: parsed.q,
      view: parsed.view,
      sort: parsed.sort,
      desc: parsed.desc,
      task: parsed.task,
      example: parsed.example,
      created: parsed.created,
    };
  },
  component: function Work() {
    const navigate = workRoute.useNavigate();
    const search = parseWorkSearch(workRoute.useSearch() as Record<string, unknown>);
    return (
      <WorkPage
        search={search}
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

export const runsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/runs",
  validateSearch: (raw: Record<string, unknown>): RunsSearch => validateRunsSearch(raw),
  component: function Runs() {
    const navigate = runsRoute.useNavigate();
    const search = parseRunsSearch(runsRoute.useSearch() as Record<string, unknown>);
    return (
      <RunsPage
        search={search}
        onSearch={(next) => void navigate({ search: parseRunsSearch(next as Record<string, unknown>) })}
      />
    );
  },
});

export const runDetailRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/runs/$id",
  component: function RunDetail() {
    const { id } = runDetailRoute.useParams();
    return <RunDetailPage key={id} id={id} />;
  },
});

export const routinesRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/routines",
  component: RoutinesPage,
});

export const plansRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/plans",
  validateSearch: (raw: Record<string, unknown>): PlansSearch => validatePlansSearch(raw),
  component: function Plans() {
    const navigate = plansRoute.useNavigate();
    const search = parsePlansSearch(plansRoute.useSearch() as Record<string, unknown>);
    return (
      <PlansPage
        search={search}
        onSearch={(next) =>
          void navigate({ search: parsePlansSearch(next as unknown as Record<string, unknown>) })
        }
      />
    );
  },
});

export const planDetailRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/plans/$id",
  component: function PlanDetail() {
    const { id } = planDetailRoute.useParams();
    return <PlanDetailPage key={id} id={id} />;
  },
});

export const delegationDetailRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/delegations/$id",
  component: function DelegationDetail() {
    const { id } = delegationDetailRoute.useParams();
    return <DelegationDetailPage key={id} id={id} />;
  },
});

export const agentsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/agents",
  validateSearch: (raw: Record<string, unknown>): AgentsSearch => validateAgentsSearch(raw),
  component: function Agents() {
    const search = parseAgentsSearch(agentsRoute.useSearch() as Record<string, unknown>);
    return <AgentsPage search={search} />;
  },
});

export const messagesRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/messages",
  validateSearch: (raw: Record<string, unknown>): MessagesSearch => validateMessagesSearch(raw),
  component: function Messages() {
    const navigate = messagesRoute.useNavigate();
    const search = parseMessagesSearch(messagesRoute.useSearch() as Record<string, unknown>);
    return (
      <MessagesPage
        search={search}
        onSearch={(next) =>
          void navigate({ search: parseMessagesSearch(next as unknown as Record<string, unknown>) })
        }
      />
    );
  },
});

export const costsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/costs",
  validateSearch: (raw: Record<string, unknown>): CostsSearch => validateCostsSearch(raw),
  component: function Costs() {
    const navigate = costsRoute.useNavigate();
    const search = parseCostsSearch(costsRoute.useSearch() as Record<string, unknown>);
    return (
      <CostsPage
        search={search}
        onSearch={(next) =>
          void navigate({ search: parseCostsSearch(next as unknown as Record<string, unknown>) })
        }
      />
    );
  },
});

export const memoryRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/memory",
  validateSearch: (raw: Record<string, unknown>): MemorySearch => validateMemorySearch(raw),
  component: function Memory() {
    const navigate = memoryRoute.useNavigate();
    const search = parseMemorySearch(memoryRoute.useSearch() as Record<string, unknown>);
    return (
      <MemoryPage
        search={search}
        onSearch={(next) =>
          void navigate({ search: parseMemorySearch(next as unknown as Record<string, unknown>) })
        }
      />
    );
  },
});

export const memoryNoteRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/memory/$id",
  component: function MemoryNote() {
    const { id } = memoryNoteRoute.useParams();
    return <MemoryNotePage key={id} id={id} />;
  },
});

export const computationsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/computations",
  validateSearch: (raw: Record<string, unknown>): ComputationsSearch =>
    validateComputationsSearch(raw),
  component: function Computations() {
    const navigate = computationsRoute.useNavigate();
    const search = parseComputationsSearch(computationsRoute.useSearch() as Record<string, unknown>);
    return (
      <ComputationsPage
        search={search}
        onSearch={(next) =>
          void navigate({
            search: parseComputationsSearch(next as unknown as Record<string, unknown>),
          })
        }
      />
    );
  },
});

export const computationDetailRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/computations/$id",
  component: function ComputationDetail() {
    const { id } = computationDetailRoute.useParams();
    return <ComputationDetailPage key={id} id={id} />;
  },
});

export const activityRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/activity",
  validateSearch: (raw: Record<string, unknown>): ActivitySearch => validateActivitySearch(raw),
  component: function Activity() {
    const navigate = activityRoute.useNavigate();
    const search = parseActivitySearch(activityRoute.useSearch() as Record<string, unknown>);
    return (
      <ActivityPage
        search={search}
        onSearch={(next) =>
          void navigate({
            search: parseActivitySearch(next as unknown as Record<string, unknown>),
          })
        }
      />
    );
  },
});

export const kgRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/kg",
  validateSearch: (raw: Record<string, unknown>): KgIndexSearch => validateKgIndexSearch(raw),
  component: function KgIndex() {
    const navigate = kgRoute.useNavigate();
    const search = parseKgIndexSearch(kgRoute.useSearch() as Record<string, unknown>);
    return (
      <KgIndexPage
        search={search}
        onSearch={(next) =>
          void navigate({
            search: parseKgIndexSearch(next as unknown as Record<string, unknown>),
          })
        }
      />
    );
  },
});

export const kgEntityRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/kg/entities/$id",
  validateSearch: (raw: Record<string, unknown>): KgEntitySearch => validateKgEntitySearch(raw),
  component: function KgEntity() {
    const { id } = kgEntityRoute.useParams();
    const navigate = kgEntityRoute.useNavigate();
    const search = parseKgEntitySearch(kgEntityRoute.useSearch() as Record<string, unknown>);
    return (
      <KgEntityPage
        key={id}
        id={id}
        search={search}
        onSearch={(next) =>
          void navigate({
            search: parseKgEntitySearch(next as unknown as Record<string, unknown>),
          })
        }
      />
    );
  },
});

export const kgReviewRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/kg/review",
  component: KgReviewPage,
});

export const kgGraphRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/kg/graph",
  validateSearch: (raw: Record<string, unknown>): KgGraphSearch => validateKgGraphSearch(raw),
  component: function KgGraph() {
    const navigate = kgGraphRoute.useNavigate();
    const search = parseKgGraphSearch(kgGraphRoute.useSearch() as Record<string, unknown>);
    return (
      <KgGraphPage
        search={search}
        onSearch={(next) =>
          void navigate({
            search: parseKgGraphSearch(next as unknown as Record<string, unknown>),
          })
        }
      />
    );
  },
});

export const routeTree = rootRoute.addChildren([
  indexRoute,
  approvalsRoute,
  approvalDetailRoute,
  workRoute,
  oauthRoute,
  plansRoute,
  planDetailRoute,
  delegationDetailRoute,
  agentsRoute,
  messagesRoute,
  runsRoute,
  runDetailRoute,
  routinesRoute,
  costsRoute,
  memoryRoute,
  memoryNoteRoute,
  computationsRoute,
  computationDetailRoute,
  activityRoute,
  kgRoute,
  kgEntityRoute,
  kgReviewRoute,
  kgGraphRoute,
]);

export function createAppRouter(history?: RouterHistory) {
  return createRouter({
    routeTree,
    basepath: "/ui/app",
    ...(history ? { history } : {}),
  });
}

export const router = createAppRouter();

declare module "@tanstack/react-router" {
  interface Register {
    router: typeof router;
  }
}
