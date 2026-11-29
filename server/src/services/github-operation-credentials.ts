import { isDeepStrictEqual } from "node:util";
import { and, eq } from "drizzle-orm";
import { isUuidLike } from "@paperclipai/shared";
import {
  agents,
  heartbeatRuns,
  issues,
  projects,
  runIdentityContexts,
  type Db,
} from "@paperclipai/db";
import { conflict, forbidden, HttpError } from "../errors.js";
import { captureRunCompletionIdentity, captureRunIdentity, runIdentityGithubCredentialFields, type RunIdentityContext } from "./run-identity.js";
import {
  buildGitAuthInvocation,
  resolveManagedGitHubCredential,
  resolveManagedGitHubIdentitySelection,
} from "./git-credentials.js";
import { secretService } from "./secrets.js";
import { resolveCoreTrustPreset } from "./trust-preset-resolver.js";
import { isLowTrustQuarantined } from "./source-trust.js";

export type GitHubCredentialSummary = {
  status: "available" | "absent" | "unavailable";
  source?: "personal" | "dedicated";
  login?: string;
  reason?: string;
  connectionId?: string;
  grantId?: string;
  authenticationMode?: "managed" | "host" | "anonymous";
};

type GitHubCredentialRun = Pick<typeof heartbeatRuns.$inferSelect,
  "id" | "companyId" | "agentId" | "nativeIssueId" | "contextSnapshot">;

/** A raw GitHub token cannot enforce the low-trust read-only tool boundary. */
async function allowsGitHubCredentialExport(
  db: Db,
  run: GitHubCredentialRun,
) {
  const issueId =
    run.contextSnapshot?.issueId ??
    run.contextSnapshot?.taskId ??
    run.nativeIssueId;
  if (
    issueId !== undefined &&
    issueId !== null &&
    (typeof issueId !== "string" || !isUuidLike(issueId))
  )
    return false;
  const [agent] = await db
    .select({ companyId: agents.companyId, permissions: agents.permissions })
    .from(agents)
    .where(
      and(eq(agents.id, run.agentId), eq(agents.companyId, run.companyId)),
    );
  if (!agent) return false;
  const [issue] =
    typeof issueId === "string"
      ? await db
          .select({
            companyId: issues.companyId,
            projectId: issues.projectId,
            executionPolicy: issues.executionPolicy,
            sourceTrust: issues.sourceTrust,
          })
          .from(issues)
          .where(
            and(eq(issues.id, issueId), eq(issues.companyId, run.companyId)),
          )
      : [];
  if (issueId !== undefined && issueId !== null && !issue) return false;
  if (isLowTrustQuarantined(issue?.sourceTrust)) return false;
  const projectId = issue?.projectId ?? run.contextSnapshot?.projectId;
  if (
    projectId !== undefined &&
    projectId !== null &&
    (typeof projectId !== "string" || !isUuidLike(projectId))
  )
    return false;
  const [project] =
    typeof projectId === "string"
      ? await db
          .select({
            companyId: projects.companyId,
            executionWorkspacePolicy: projects.executionWorkspacePolicy,
          })
          .from(projects)
          .where(
            and(
              eq(projects.id, projectId),
              eq(projects.companyId, run.companyId),
            ),
          )
      : [];
  if (projectId !== undefined && projectId !== null && !project) return false;
  return (
    resolveCoreTrustPreset({
      companyId: run.companyId,
      agent,
      project,
      issue,
      run: {
        companyId: run.companyId,
        executionPolicy: run.contextSnapshot?.executionPolicy,
      },
    }).kind === "standard"
  );
}

async function saveGitHubSummary(
  db: Db,
  context: RunIdentityContext,
  summary: GitHubCredentialSummary,
) {
  if (isDeepStrictEqual(context.github, JSON.parse(JSON.stringify(summary)))) return;
  await db
    .update(runIdentityContexts)
    .set({ github: summary })
    .where(eq(runIdentityContexts.id, context.id));
}

/** No company secrets or ambient credentials are consulted by this path. */
export async function resolveGitHubOperationCredentials(
  db: Db,
  input: {
    companyId: string;
    agentId: string;
    runId: string;
  },
) {
  const { run, context } = await captureRunIdentity(db, input, { readScope: "github_credentials" });
  if (!context) throw forbidden("This run predates managed GitHub credentials");
  return resolveCapturedGitHubCredentials(db, run, context);
}

export async function resolveGitHubCompletionCredentials(
  db: Db,
  input: { companyId: string; issueId: string; runId: string },
) {
  const [source] = await db.select({ agentId: heartbeatRuns.agentId })
    .from(heartbeatRuns).where(and(eq(heartbeatRuns.id, input.runId), eq(heartbeatRuns.companyId, input.companyId),
    eq(heartbeatRuns.nativeIssueId, input.issueId))).limit(1);
  if (!source) throw forbidden("GitHub completion requires the bound task run");
  const { run, context } = await captureRunCompletionIdentity(db, { ...input, agentId: source.agentId });
  if (!run.activeIdentityContextId && !context) return { status: "absent" as const, env: {} as Record<string, string> };
  if (!context || context.companyId !== run.companyId || context.status !== "accepted") {
    throw forbidden("GitHub completion requires the run's accepted identity");
  }
  return resolveCapturedGitHubCredentials(db, run, context, input.issueId);
}

async function resolveCapturedGitHubCredentials(
  db: Db, run: GitHubCredentialRun, context: RunIdentityContext,
  completionIssueId?: string,
) {
  let summary: GitHubCredentialSummary;
  let env: Record<string, string> = {};
  const patFinal: { result?: { summary?: GitHubCredentialSummary; error?: HttpError } } = {};
  // A sponsored guest's responsible person is an internal accountability field,
  // not authorization to export that person's (or a dedicated bot's) token.
  // Re-read every policy source for each operation, including a run's retained
  // boundary after task policy edits. Deny before touching the credential store.
  if (!(await allowsGitHubCredentialExport(db, run))) {
    summary = {
      status: "unavailable",
      reason:
        "GitHub credentials are not available to low-trust or unverified executions; use authorized read-only tools.",
    };
    await saveGitHubSummary(db, context, summary);
    return {
      identityContextId: context.id,
      revision: context.revision,
      ...summary,
      env,
    };
  }
  try {
    const resolved = await resolveManagedGitHubCredential(
      db,
      secretService(db),
      run.companyId,
      {
        agentId: run.agentId,
        heartbeatRunId: run.id,
        allowStandingDelegation: false,
        responsibleUserId:
          context?.cause === "company_default"
            ? null
            : (context?.responsibleUserId ?? null),
        issueId:
          typeof run.contextSnapshot?.issueId === "string"
            ? run.contextSnapshot.issueId
            : null,
        revalidateGitHubPat: context.status === "accepted" ? async (grantId, identity, checkState) => {
          if (typeof (db as unknown as { nestedIndex?: number }).nestedIndex === "number") {
            patFinal.result = { error: conflict("GitHub credential authority requires a top-level transaction") };
            return false;
          }
          try {
            patFinal.result = await db.transaction(async tx => {
              const executor = tx as unknown as Db;
              const [held] = await tx.select().from(runIdentityContexts).where(and(
                eq(runIdentityContexts.id, context.id), eq(runIdentityContexts.companyId, run.companyId),
                eq(runIdentityContexts.runId, run.id), eq(runIdentityContexts.status, "accepted"),
              )).for("no key update", { noWait: true });
              if (!held) return { error: forbidden("GitHub run identity is unavailable") };
              const [currentRun] = await tx.select(runIdentityGithubCredentialFields).from(heartbeatRuns).where(and(
                eq(heartbeatRuns.id, run.id), eq(heartbeatRuns.companyId, run.companyId), eq(heartbeatRuns.agentId, run.agentId),
                completionIssueId ? eq(heartbeatRuns.nativeIssueId, completionIssueId) : undefined,
              )).limit(1);
              const [pending] = await tx.select({ id: runIdentityContexts.id }).from(runIdentityContexts).where(and(
                eq(runIdentityContexts.companyId, run.companyId), eq(runIdentityContexts.runId, run.id),
                eq(runIdentityContexts.status, "pending"),
              )).limit(1);
              let finalSummary: GitHubCredentialSummary = { status: "unavailable", source: "personal", reason: "GitHub PAT access is not authorized" };
              let error: HttpError | undefined;
              if (!currentRun || (currentRun.status !== "running" && !(completionIssueId && currentRun.status === "succeeded"))) {
                error = forbidden("Credential acquisition requires this agent's active run");
              } else if (pending) {
                error = conflict("Message acceptance is being reconciled; retry credential acquisition");
              } else if (currentRun.activeIdentityContextId !== context.id || held.revision !== context.revision
                || held.responsibleUserId !== context.responsibleUserId
                || currentRun.responsibleUserId !== held.responsibleUserId) {
                error = conflict("Run identity changed; retry credential acquisition");
              } else if (!(await allowsGitHubCredentialExport(executor, currentRun))) {
                finalSummary = { status: "unavailable", reason: "GitHub credentials are not available to low-trust or unverified executions; use authorized read-only tools." };
              } else {
                const selection = await resolveManagedGitHubIdentitySelection(executor, run.companyId, {
                  agentId: run.agentId, allowStandingDelegation: false,
                  responsibleUserId: context.cause === "company_default" ? null : context.responsibleUserId,
                });
                if (selection.grant?.id === grantId && await checkState(executor)) {
                  finalSummary = { status: "available", source: "personal", login: identity.login,
                    connectionId: selection.grant.connectionId, grantId, authenticationMode: "managed" };
                }
              }
              await saveGitHubSummary(executor, held, finalSummary);
              return { summary: finalSummary, error };
            }, { isolationLevel: "repeatable read", accessMode: "read write" });
          } catch (error) {
            let cause: unknown = error;
            let retryable = false;
            for (let depth = 0; depth < 5 && cause && typeof cause === "object"; depth++) {
              const candidate = cause as { code?: unknown; cause?: unknown };
              if (candidate.code === "55P03" || candidate.code === "40001") { retryable = true; break; }
              cause = candidate.cause;
            }
            patFinal.result = retryable
              ? { error: conflict("GitHub credential authority changed; retry acquisition") }
              : { summary: { status: "unavailable", reason: "GitHub credentials are temporarily unavailable" } };
          }
          return patFinal.result.summary?.status === "available";
        } : undefined,
      },
    );
    if (resolved.errorCode === "github_pat_requires_root") {
      patFinal.result = { error: conflict("GitHub credential authority requires a top-level transaction") };
    }
    if (resolved.credential) {
      summary = {
        status: "available",
        source: resolved.credential.identitySource,
        login: resolved.credential.githubIdentity?.login,
        connectionId: resolved.credential.connectionId,
        grantId: resolved.credential.grantId,
        authenticationMode: "managed",
      };
      env = buildGitAuthInvocation(resolved.credential).env;
    } else {
      summary = {
        status: resolved.configured ? "unavailable" : "absent",
        source: resolved.identitySource ?? "personal",
        reason: resolved.error ?? "No GitHub identity connected",
      };
    }
  } catch {
    // Provider/secret errors can contain sensitive response bodies. Never persist them.
    summary = {
      status: "unavailable",
      reason: "GitHub credentials are temporarily unavailable",
    };
  }
  if (patFinal.result?.error) throw patFinal.result.error;
  if (patFinal.result?.summary?.status === "unavailable") {
    summary = patFinal.result.summary;
    env = {};
  } else if (!patFinal.result) await saveGitHubSummary(db, context, summary);
  return {
    identityContextId: context?.id ?? null,
    revision: context?.revision ?? null,
    ...summary,
    env,
  };
}
