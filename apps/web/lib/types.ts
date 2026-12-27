export type Case = {
  id: string; title: string; severity: number; status: string; confidence: string; score: number;
  host: string | null; sla_due: string; created_at: string; verdict: string | null; llm_cost_usd: number;
};

export type Metrics = {
  volume: number; closed: number; mttr_seconds: number; noise_removed_pct: number;
  actions_auto: number; actions_approved: number; llm_cost_usd: number; pending_approvals: number;
  by_status: Record<string, number>; by_severity: Record<string, number>;
};

export type Approval = {
  id: string; case_id: string | null; type: string; target: string; requester: string;
  decision: { reasons: string[]; blast_radius?: number; tier?: number; [k: string]: unknown };
};

export const OPEN = (c: Case) => !["closed", "false_positive"].includes(c.status);
