import type { RunRow } from "./runs";

// A dispatch can end on the hub before its worker stops. A later receipt
// can confirm the stop without changing the run's status or end time.
export function dispatchStop(run: RunRow) {
  if (run.kind !== "dispatch") return null;
  const lostLease = run.status === "failed" && run.failure_reason === "lease_expired_outcome_unknown";
  if (run.status !== "cancelled" && !lostLease) {
    const live = run.status === "claimed" || run.status === "launched" || run.status === "running";
    return live && run.termination_outcome === "requested"
      ? { label: "Stop requested", confirmed: false, recorded: null }
      : null;
  }

  const confirmed = run.termination_outcome === "confirmed";
  return {
    label: confirmed ? "Stop confirmed" : "Stop unconfirmed",
    confirmed,
    recorded: lostLease ? "hub recorded failure" : "hub recorded cancellation",
  };
}
