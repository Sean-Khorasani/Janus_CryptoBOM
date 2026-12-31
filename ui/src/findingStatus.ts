// Canonical finding lifecycle statuses (must match server/internal/store.UpdateFindingStatus).
export type FindingStatus = "open" | "accepted_risk" | "false_positive" | "remediated";

export const FINDING_STATUSES: FindingStatus[] = ["open", "accepted_risk", "false_positive", "remediated"];

const legacyAliases: Record<string, FindingStatus> = {
  accepted: "accepted_risk",
  "accepted-risk": "accepted_risk",
  accepted_risk: "accepted_risk",
  "false-positive": "false_positive",
  false_positive: "false_positive",
  remediated: "remediated",
  open: "open",
};

export function normalizeFindingStatus(raw: string | undefined | null): FindingStatus {
  if (!raw) return "open";
  return legacyAliases[raw] ?? "open";
}

export function isTriagedStatus(raw: string | undefined | null): boolean {
  const status = normalizeFindingStatus(raw);
  return status === "remediated" || status === "false_positive" || status === "accepted_risk";
}

export function statusLabel(raw: string | undefined | null): string {
  switch (normalizeFindingStatus(raw)) {
    case "accepted_risk":
      return "Accepted";
    case "false_positive":
      return "False Positive";
    case "remediated":
      return "Remediated";
    default:
      return "Open";
  }
}