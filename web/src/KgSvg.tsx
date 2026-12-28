/**
 * Pure-React inline SVG renderer for bounded Knowledge Graph diagrams
 * (`kg_path` and `k_hop`) plus shared target link & subnav helpers.
 *
 * Security: renders every label strictly as React JSX text nodes (never
 * `dangerouslySetInnerHTML`) and validates every `<a href>` through
 * `safeInternalHref` before attaching it.
 */
import { Link } from "@tanstack/react-router";
import type { MouseEvent, ReactNode } from "react";
import {
  type KgRouteTarget,
  safeInternalHref,
  safeSegment,
  type SvgDiagram,
} from "./kg";

export function KgTargetLink({
  target,
  children,
  className,
}: {
  target: KgRouteTarget;
  children: ReactNode;
  className?: string;
}) {
  switch (target.kind) {
    case "entity":
      if (!safeSegment(target.id)) return <span className={className}>{children}</span>;
      return (
        <Link to="/kg/entities/$id" params={{ id: target.id }} className={className}>
          {children}
        </Link>
      );
    case "task":
      return (
        <Link to="/work" search={{ task: target.taskId }} className={className}>
          {children}
        </Link>
      );
    case "memory":
      if (!safeSegment(target.id)) return <span className={className}>{children}</span>;
      return (
        <Link to="/memory/$id" params={{ id: target.id }} className={className}>
          {children}
        </Link>
      );
    case "plan":
      if (!safeSegment(target.id)) return <span className={className}>{children}</span>;
      return (
        <Link to="/plans/$id" params={{ id: target.id }} className={className}>
          {children}
        </Link>
      );
    case "run":
      if (!safeSegment(target.id)) return <span className={className}>{children}</span>;
      return (
        <Link to="/runs/$id" params={{ id: target.id }} className={className}>
          {children}
        </Link>
      );
    case "graph_khop":
      if (!safeSegment(target.seed)) return <span className={className}>{children}</span>;
      return (
        <Link to="/kg/graph" search={{ mode: "khop", seed: target.seed }} className={className}>
          {children}
        </Link>
      );
    case "graph_path":
      if (!safeSegment(target.from)) return <span className={className}>{children}</span>;
      return (
        <Link to="/kg/graph" search={{ mode: "path", from: target.from }} className={className}>
          {children}
        </Link>
      );
    case "none":
      return <span className={className}>{children}</span>;
  }
}

export function KgEntityLink({
  id,
  label,
  className,
}: {
  id: string;
  label: string;
  className?: string;
}) {
  if (!safeSegment(id)) {
    return <span className={className}>{label}</span>;
  }
  return (
    <Link to="/kg/entities/$id" params={{ id }} className={className}>
      {label}
    </Link>
  );
}

export function KgSubnav({
  current,
  entityId,
}: {
  current?: "search" | "review" | "graph";
  entityId?: string;
}) {
  const validEntityId = entityId && safeSegment(entityId) ? entityId : undefined;
  return (
    <nav aria-label="Knowledge views" className="mb-4 flex flex-wrap gap-3 text-sm">
      <Link
        to="/kg"
        aria-current={current === "search" ? "page" : undefined}
        className={current === "search" ? "font-semibold text-fg no-underline" : undefined}
      >
        Search
      </Link>
      <Link
        to="/kg/review"
        aria-current={current === "review" ? "page" : undefined}
        className={current === "review" ? "font-semibold text-fg no-underline" : undefined}
      >
        Review queue
      </Link>
      {validEntityId ? (
        <>
          <Link to="/kg/graph" search={{ mode: "khop", seed: validEntityId }}>
            k-hop graph
          </Link>
          <Link to="/kg/graph" search={{ mode: "path", from: validEntityId }}>
            Find path from here
          </Link>
        </>
      ) : (
        <Link
          to="/kg/graph"
          aria-current={current === "graph" ? "page" : undefined}
          className={current === "graph" ? "font-semibold text-fg no-underline" : undefined}
        >
          Graph view
        </Link>
      )}
    </nav>
  );
}

export function KgSvg({
  diagram,
  ariaLabel,
  onNavigate,
}: {
  diagram: SvgDiagram;
  ariaLabel: string;
  onNavigate?: (target: KgRouteTarget) => void;
}) {
  function handleNodeClick(e: MouseEvent<Element>, target: KgRouteTarget) {
    if (!onNavigate || target.kind === "none") return;
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
    e.preventDefault();
    onNavigate(target);
  }

  return (
    <div className="kg-svg-wrap">
      <svg
        className="kg-svg"
        viewBox={`0 0 ${diagram.width} ${diagram.height}`}
        width={diagram.width}
        height={diagram.height}
        role="img"
        aria-label={ariaLabel}
      >
        {diagram.edges.map((edge, idx) => (
          <g key={`edge-${idx}-${edge.x1}-${edge.y1}-${edge.x2}-${edge.y2}`}>
            <line
              className="kg-edge"
              x1={edge.x1}
              y1={edge.y1}
              x2={edge.x2}
              y2={edge.y2}
            />
            <text className="kg-edge-label" x={edge.mx} y={edge.my}>
              {edge.label}
            </text>
          </g>
        ))}
        {diagram.nodes.map((node, idx) => {
          const safeHref = safeInternalHref(node.href);
          const body = (
            <>
              <rect
                className={node.highlight ? "kg-node hi" : "kg-node"}
                x={node.x - 68}
                y={node.y - 22}
                width={136}
                height={44}
                rx={6}
              />
              <text className="kg-node-label" x={node.x} y={node.y - 2}>
                {node.label}
              </text>
              <text className="kg-node-kind" x={node.x} y={node.y + 14}>
                {node.kind}
              </text>
            </>
          );

          if (safeHref) {
            return (
              <a
                key={`node-${idx}-${node.id}`}
                href={safeHref}
                onClick={(e) => handleNodeClick(e, node.target)}
              >
                {body}
              </a>
            );
          }
          return <g key={`node-${idx}-${node.id}`}>{body}</g>;
        })}
      </svg>
      {(diagram.omittedNodes > 0 || diagram.omittedEdges > 0) && (
        <p className="mt-2 text-xs text-muted">
          Diagram capped for readability ({diagram.omittedNodes} more nodes,{" "}
          {diagram.omittedEdges} more edges listed below).
        </p>
      )}
    </div>
  );
}
