import { z } from "zod";
import { SEVERITIES } from "./types";

/** Zod schemas used to validate reports and review annotations loaded from disk or uploaded. */

const severity = z.enum(SEVERITIES);
const verification = z.enum([
  "automated",
  "manually_verified",
  "false_positive",
  "unverified_recommendation",
]);

export const evidenceSchema = z.object({
  file: z.string(),
  pointer: z.string().optional(),
  line: z.number().int().positive().optional(),
  snippet: z.string(),
});

export const findingSchema = z.object({
  id: z.string(),
  ruleId: z.string(),
  ruleName: z.string(),
  severity,
  title: z.string(),
  description: z.string(),
  risk: z.string(),
  remediation: z.string(),
  confidence: z.enum(["high", "medium", "low"]),
  method: z.enum(["static", "heuristic", "manual_review"]),
  evidence: z.array(evidenceSchema),
  verification,
  reviewerNote: z.string().optional(),
  server: z.string().optional(),
  baselineState: z.enum(["new", "unchanged", "updated"]).optional(),
  standards: z
    .object({
      cwe: z.array(z.string().regex(/^CWE-\d{1,5}$/)).max(8),
      owasp: z.array(z.string().regex(/^(?:LLM(?:0[1-9]|10):20\d\d|ASI(?:0[1-9]|10))$/)).max(8),
    })
    .optional(),
  acceptance: z
    .object({
      reason: z.string().max(2000),
      expires: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
      acceptedBy: z.string().max(200).optional(),
      entry: z.number().int().nonnegative(),
    })
    .optional(),
});

const label = z.string().max(500);
const LIST_MAX = 5000;

export const scanContextSchema = z.object({
  owner: label.optional(),
  device: label.optional(),
  team: label.optional(),
  repo: label.optional(),
  scannedAt: z.string().max(40),
});

export const scanInventorySchema = z.object({
  mcpServers: z
    .array(
      z.object({
        name: label,
        file: label,
        scope: z.enum(["project", "user"]),
        transport: label,
        package: label.optional(),
        version: label.optional(),
        pinning: z.enum(["pinned", "unpinned", "local", "none"]),
        host: label.optional(),
        auth: z.boolean().optional(),
        disabled: z.boolean(),
      }),
    )
    .max(LIST_MAX),
  permissions: z
    .array(
      z.object({
        file: label,
        scope: z.enum(["project", "user"]),
        product: label,
        mode: label.optional(),
        sandbox: label.optional(),
        skipBypassPrompt: z.boolean().optional(),
        allow: z.number().int().nonnegative(),
        deny: z.number().int().nonnegative(),
        broadShell: z.boolean(),
      }),
    )
    .max(LIST_MAX),
  hooks: z.array(z.object({ file: label, event: label, executable: label })).max(LIST_MAX),
  extensions: z
    .array(
      z.object({
        file: label,
        kind: z.enum(["command", "skill", "subagent"]),
        name: label,
        tools: z.number().int().nonnegative(),
      }),
    )
    .max(LIST_MAX),
  n8nWorkflows: z
    .array(
      z.object({
        file: label,
        name: label,
        nodes: z.number().int().nonnegative(),
        agents: z.number().int().nonnegative(),
        tools: z.number().int().nonnegative(),
      }),
    )
    .max(LIST_MAX),
  truncated: z.boolean().optional(),
});

export const scanResultSchema = z.object({
  schemaVersion: z.string(),
  tool: z.object({ name: z.literal("nivoryn"), version: z.string() }),
  assessmentId: z.string(),
  createdAt: z.string(),
  project: z.object({ name: z.string(), root: z.string() }),
  scope: z.object({ includeUserConfig: z.boolean(), supportedSources: z.array(z.string()) }),
  complete: z.boolean(),
  sources: z.array(
    z.object({
      displayPath: z.string(),
      kind: z.string(),
      label: z.string(),
      scope: z.enum(["project", "user"]),
      status: z.enum(["parsed", "parse_error", "unreadable", "skipped"]),
      detail: z.string().optional(),
    }),
  ),
  findings: z.array(findingSchema),
  coverage: z.array(
    z.object({
      ruleId: z.string(),
      ruleName: z.string(),
      status: z.enum(["evaluated", "not_applicable"]),
      sourcesEvaluated: z.number(),
      findings: z.number(),
      failedSources: z.number().optional(),
    }),
  ),
  summary: z.object({
    counts: z.record(severity, z.number()),
    total: z.number(),
    highestSeverity: severity.nullable(),
  }),
  plainSummary: z.array(z.string().max(500)).max(10).optional(),
  notChecked: z.array(z.string()),
  limitations: z.array(z.string()),
  baseline: z
    .object({
      path: z.string(),
      assessmentId: z.string(),
      toolVersion: z.string(),
      createdAt: z.string(),
      new: z.number(),
      unchanged: z.number(),
      updated: z.number(),
      absent: z.number(),
    })
    .optional(),
  accepted: z.array(findingSchema).optional(),
  ignore: z
    .object({
      path: z.string(),
      entries: z.number(),
      accepted: z.number(),
      expired: z.number(),
      stale: z.number(),
      warnings: z.array(z.string()),
    })
    .optional(),
  context: scanContextSchema.optional(),
  inventory: scanInventorySchema.optional(),
});

export const reviewAnnotationsSchema = z.object({
  reviewer: z.string().max(200).optional(),
  clientName: z.string().max(200).optional(),
  workflowName: z.string().max(200).optional(),
  executiveSummary: z.string().max(5000).optional(),
  retest: z
    .object({
      status: z.enum(["not_requested", "requested", "completed"]),
      date: z.string().optional(),
      notes: z.string().max(2000).optional(),
    })
    .optional(),
  findings: z
    .record(
      z.string(),
      z.object({
        verification: verification.optional(),
        severity: severity.optional(),
        note: z.string().max(4000).optional(),
      }),
    )
    .optional(),
  additionalRecommendations: z
    .array(z.object({ title: z.string().max(200), detail: z.string().max(4000) }))
    .optional(),
});
