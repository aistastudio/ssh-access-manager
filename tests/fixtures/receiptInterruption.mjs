export const startedAt = 1_800_000_000_000;

export const scenarios = {
  before: { phase: "pending", file: "original", status: "incomplete" },
  after: { phase: "committed", file: "desired", status: "consistent" },
  edited: { phase: "committed", file: "different", status: "conflict" },
  pending: { phase: "pending", file: "desired", status: "incomplete" },
  lost: { phase: "pending", file: "desired", status: "incomplete" },
  conflict: { phase: "pending", file: "different", status: "incomplete" },
  version: { phase: "pending", file: "desired", status: "incomplete" },
  published: { phase: "committed", file: "desired", status: "consistent" },
  confirmed: { phase: "committed", file: "desired", status: "consistent" },
  copied: { phase: "committed", file: "desired", status: "consistent" },
  unlogged: { phase: "committed", file: "desired", status: "consistent" },
  modified: { phase: "committed", file: "different", status: "conflict" },
  substituted: { markerStatus: "conflict", phase: null, file: "desired", status: "conflict" },
};

export function evidence(scenario = "before") {
  const { phase, file, markerStatus = "matched" } = scenarios[scenario];
  return {
    scenario,
    receipt: {
      receipt_id: "0".repeat(64),
      started_at_ms: startedAt,
      checked_at_ms: null,
      verified_at_ms: null,
      outcome: "unassessed",
      historical_outcome: null,
      held: false,
      pin_matches: true,
    },
    marker: {
      checked_at_ms: startedAt + 20,
      status: markerStatus,
      phase,
      updated_at_ms: markerStatus === "matched" ? startedAt + 10 : null,
    },
    file: {
      checked_at_ms: startedAt + 30,
      file,
      listed: scenario !== "before",
      login: "profile",
      context_changed: false,
    },
    login: scenario === "before" ? { code: "AuthRejected" } : {
      checked_at_ms: startedAt + 40,
      login: "candidate",
    },
  };
}
