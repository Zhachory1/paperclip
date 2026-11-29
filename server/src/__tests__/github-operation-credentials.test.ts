import { resolveExternalTestDatabaseUrl } from "./helpers/external-test-database.js";
import { githubCredentialsFixture } from "./helpers/github-credentials-fixture.js";
import { createNativeGitHubAccess } from "../services/native-runtime/native-github-access.js";
import express from "express";
import request from "supertest";
import { runtimeConnectionIntentRoutes } from "../routes/connection-intents.js";
import { createRuntimeToolsToken } from "../runtime-tools-token.js";
import { errorHandler } from "../middleware/index.js";
import { randomUUID } from "node:crypto";
import { and, eq } from "drizzle-orm";
import { createFullDatabaseResponseCapture, installDatabaseResponseCapture } from "./helpers/full-database-response-capture.js";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {
  agents,
  companies,
  companyMemberships,
  companySecrets,
  companySecretVersions,
  connectionGrants,
  createDb,
  heartbeatRuns,
  issueComments,
  issues,
  projects,
  runIdentityContexts,
  toolApplications,
  toolConnectionInstalls,
  toolConnections,
  userSecretDefinitions,
} from "@paperclipai/db";
import { LOW_TRUST_REVIEW_PRESET } from "@paperclipai/shared";
import {
  getEmbeddedPostgresTestSupport,
  startEmbeddedPostgresTestDatabase,
} from "./helpers/embedded-postgres.js";
import {
  initializeRunIdentity,
  captureRunIdentity,
  reserveSteeredIdentity,
} from "../services/run-identity.js";
import { resolveGitHubCompletionCredentials, resolveGitHubOperationCredentials } from "../services/github-operation-credentials.js";
import { toolAccessService } from "../services/tool-access.js";
import type { ConnectionManagementContext } from "../services/connection-management.js";
import {
  createIssueGitRemoteAuthProvider,
  filterResolvedGitHubConnectionsForRun,
  resolveManagedGitHubIdentitySelection,
} from "../services/git-credentials.js";

const vault = vi.hoisted(() => ({
  resolveUserSecretValue: vi.fn(
    async (_company: string, input: { responsibleUserId: string; definitionId: string; version: number | "latest" }) => ({
      value: `test-token-${input.responsibleUserId}`,
      manifestEntry: { secretId: "", version: 1 },
    }),
  ),
  resolveSecretValue: vi.fn(async () => "test-dedicated-token"),
  syncUserSecretDeclarationsForTarget: vi.fn(async () => {}),
}));
vi.mock("../services/secrets.js", () => ({ secretService: () => vault }));
const external = resolveExternalTestDatabaseUrl("PAPERCLIP_GITHUB_CREDENTIAL_TEST_DATABASE_URL");
const support = external ? { supported: true } : await getEmbeddedPostgresTestSupport();
(support.supported ? describe : describe.skip)(
  "operation-time GitHub credential resolution",
  () => {
    let database: Awaited<ReturnType<typeof startEmbeddedPostgresTestDatabase>> | undefined,
      db: ReturnType<typeof createDb>;
    beforeAll(async () => {
      vi.stubEnv(
        "PAPERCLIP_AGENT_JWT_SECRET",
        "test-github-broker-signing-secret",
      );
      if (!external) database = await startEmbeddedPostgresTestDatabase(
        "paperclip-github-operation-",
      );
      db = createDb(external ?? database!.connectionString);
      vault.resolveUserSecretValue.mockImplementation(async (companyId, input) => {
        const [secret] = await db.select({ id: companySecrets.id, latestVersion: companySecrets.latestVersion }).from(companySecrets)
          .where(and(eq(companySecrets.companyId, companyId), eq(companySecrets.userSecretDefinitionId, input.definitionId),
            eq(companySecrets.ownerUserId, input.responsibleUserId))).limit(1);
        return { value: `test-token-${input.responsibleUserId}`,
          manifestEntry: { secretId: secret?.id ?? "", version: input.version === "latest" ? secret?.latestVersion ?? 1 : input.version } };
      });
    }, 30_000);
    afterAll(async () => {
      await db?.$client.end({ timeout: 1 });
      await database?.cleanup();
      vi.unstubAllEnvs();
    }, 60_000);
    const { seed, grant, switchTo } = githubCredentialsFixture(() => db);
    const patGrant = async (input: Awaited<ReturnType<typeof seed>>) => {
      const selected = await grant(input, "A");
      await db.update(toolConnections).set({ authKind: "api_key" }).where(eq(toolConnections.id, selected.connectionId));
      await db.insert(companySecretVersions).values({ secretId: selected.secretId, version: 1,
        material: {}, valueSha256: "synthetic", fingerprintSha256: "synthetic", status: "current" });
      return selected;
    };
    it.each(["cancel", "trust"] as const)("returns retryable conflict while the final summary is locked before %s", async change => {
      const input = await seed(), selected = await patGrant(input);
      const config = { sourceTemplateKey: "github", connectionMethodKey: "mcp-key",
        githubPatGitAccess: { enabled: true, grantId: selected.id } };
      await db.update(toolConnections).set({ config }).where(eq(toolConnections.id, selected.connectionId));
      await db.update(connectionGrants).set({ providerTenant: null,
        credentialSecretRefs: [{ secretId: selected.secretId, configPath: "credentials.authorization", versionSelector: "latest" }],
      }).where(eq(connectionGrants.id, selected.id));
      const locker = createDb(external ?? database!.connectionString);
      let release!: () => void, acquired!: () => void, writing!: () => void;
      const held = new Promise<void>(resolve => { release = resolve; });
      const locked = new Promise<void>(resolve => { acquired = resolve; });
      const summaryStarted = new Promise<void>(resolve => { writing = resolve; });
      let lockTask: Promise<unknown> | undefined;
      const update = db.update.bind(db);
      const spy = vi.spyOn(db, "update").mockImplementation(((table: Parameters<typeof db.update>[0]) => {
        if (table === runIdentityContexts) writing();
        return update(table);
      }) as typeof db.update);
      vi.stubGlobal("fetch", vi.fn(async () => {
        lockTask = locker.transaction(async tx => {
          await tx.select({ id: runIdentityContexts.id }).from(runIdentityContexts).where(eq(runIdentityContexts.runId, input.runId)).for("update");
          acquired(); await held;
        });
        await locked;
        return Response.json({ id: 123, login: "octocat" });
      }));
      try {
        const result = resolveGitHubOperationCredentials(db, input).then(value => ({ value }), error => ({ error }));
        const first = await Promise.race([result, summaryStarted.then(() => ({ blocked: true }))]);
        if (change === "cancel") await db.update(heartbeatRuns).set({ status: "cancelled" }).where(eq(heartbeatRuns.id, input.runId));
        else await db.update(issues).set({ executionPolicy: { authorizationPolicy: { trustPreset: LOW_TRUST_REVIEW_PRESET,
          trustBoundary: { mode: LOW_TRUST_REVIEW_PRESET, companyId: input.companyId, rootIssueId: input.issueId,
            issueIds: [input.issueId], allowedAgentIds: [input.agentId], allowedToolClasses: ["git.read"] } } } }).where(eq(issues.id, input.issueId));
        release(); await lockTask;
        expect(first).toMatchObject({ error: { status: 409 } });
        const saved = await db.select().from(runIdentityContexts).where(eq(runIdentityContexts.runId, input.runId));
        expect(saved[0].github?.status).not.toBe("available");
        if (change === "cancel") await expect(resolveGitHubOperationCredentials(db, input)).rejects.toMatchObject({ status: 403 });
        else expect(await resolveGitHubOperationCredentials(db, input)).toMatchObject({ status: "unavailable", env: {} });
      } finally { release(); await lockTask; spy.mockRestore(); vi.unstubAllGlobals(); await locker.$client.end({ timeout: 1 }); }
    }, 15_000);
    it.each(["denied", "available"] as const)("persists only the final PAT denial when the prior summary is %s", async prior => {
      const input = await seed(), selected = await patGrant(input);
      const config = { sourceTemplateKey: "github", connectionMethodKey: "mcp-key" };
      await db.update(toolConnections).set({ config: { ...config, githubPatGitAccess: { enabled: true, grantId: selected.id } } }).where(eq(toolConnections.id, selected.connectionId));
      await db.update(connectionGrants).set({ providerTenant: null,
        credentialSecretRefs: [{ secretId: selected.secretId, configPath: "credentials.authorization", versionSelector: "latest" }],
      }).where(eq(connectionGrants.id, selected.id));
      const denial = { status: "unavailable" as const, source: "personal" as const, reason: "GitHub PAT access is not authorized" };
      await db.update(runIdentityContexts).set({ github: prior === "denied" ? denial
        : { status: "available", source: "personal", login: "old", connectionId: selected.connectionId, grantId: selected.id, authenticationMode: "managed" } }).where(eq(runIdentityContexts.runId, input.runId));
      vi.stubGlobal("fetch", vi.fn(async () => {
        await db.update(toolConnections).set({ config }).where(eq(toolConnections.id, selected.connectionId));
        return Response.json({ id: 123, login: "octocat" });
      }));
      try {
        expect(await resolveGitHubOperationCredentials(db, input)).toMatchObject({ status: "unavailable", env: {} });
        expect((await db.select().from(runIdentityContexts).where(eq(runIdentityContexts.runId, input.runId)))[0].github).toEqual(denial);
      } finally { vi.unstubAllGlobals(); }
    });
    it.each([{ authKind: "oauth", transport: "mcp_remote" }, { authKind: "api_key", transport: "rest_api" }] as const)(
      "denies PAT export for mismatched connection provenance %o", async provenance => {
        const input = await seed(), selected = await patGrant(input);
        await db.update(toolConnections).set({ ...provenance, config: { sourceTemplateKey: "github", connectionMethodKey: "mcp-key",
          githubPatGitAccess: { enabled: true, grantId: selected.id } } }).where(eq(toolConnections.id, selected.connectionId));
        await db.update(connectionGrants).set({ providerTenant: null,
          credentialSecretRefs: [{ secretId: selected.secretId, configPath: "credentials.authorization", versionSelector: "latest" }],
        }).where(eq(connectionGrants.id, selected.id));
        vault.resolveUserSecretValue.mockClear();
        const fetchMock = vi.fn(async () => Response.json({ id: 123, login: "octocat" }));
        vi.stubGlobal("fetch", fetchMock);
        try {
          expect(await resolveGitHubOperationCredentials(db, input)).toMatchObject({ status: "unavailable", env: {} });
          expect(vault.resolveUserSecretValue).not.toHaveBeenCalled();
          expect(fetchMock).not.toHaveBeenCalled();
        } finally { vi.unstubAllGlobals(); }
      });
    it.each(["secret", "version"] as const)("rejects a mismatched resolved PAT manifest %s before /user", async mismatch => {
      const input = await seed(), selected = await patGrant(input);
      await db.update(toolConnections).set({ config: { sourceTemplateKey: "github", connectionMethodKey: "mcp-key",
        githubPatGitAccess: { enabled: true, grantId: selected.id } } }).where(eq(toolConnections.id, selected.connectionId));
      await db.update(connectionGrants).set({ providerTenant: null,
        credentialSecretRefs: [{ secretId: selected.secretId, configPath: "credentials.authorization", versionSelector: 1 }],
      }).where(eq(connectionGrants.id, selected.id));
      vault.resolveUserSecretValue.mockResolvedValueOnce({ value: "test-token-A", manifestEntry: {
        secretId: mismatch === "secret" ? randomUUID() : selected.secretId, version: mismatch === "version" ? 2 : 1,
      } });
      const fetchMock = vi.fn();
      vi.stubGlobal("fetch", fetchMock);
      try {
        expect(await resolveGitHubOperationCredentials(db, input)).toMatchObject({ status: "unavailable", env: {} });
        expect(fetchMock).not.toHaveBeenCalled();
      } finally { vi.unstubAllGlobals(); }
    });
    it.each(["consent", "authKind", "transport"] as const)("denies PAT when %s changes while the available summary waits", async change => {
      const input = await seed(), selected = await patGrant(input);
      const config = { sourceTemplateKey: "github", connectionMethodKey: "mcp-key" };
      await db.update(toolConnections).set({ config: { ...config, githubPatGitAccess: { enabled: true, grantId: selected.id } } })
        .where(eq(toolConnections.id, selected.connectionId));
      await db.update(connectionGrants).set({ providerTenant: null,
        credentialSecretRefs: [{ secretId: selected.secretId, configPath: "credentials.authorization", versionSelector: "latest" }],
      }).where(eq(connectionGrants.id, selected.id));
      const locker = createDb(external ?? database!.connectionString);
      let release!: () => void, acquired!: () => void;
      const held = new Promise<void>(resolve => { release = resolve; });
      const locked = new Promise<void>(resolve => { acquired = resolve; });
      let lockTask: Promise<unknown> | undefined;
      vi.stubGlobal("fetch", vi.fn(async () => {
        lockTask = locker.transaction(async tx => {
          await tx.select({ id: runIdentityContexts.id }).from(runIdentityContexts).where(eq(runIdentityContexts.runId, input.runId)).for("update");
          acquired();
          await held;
        });
        await locked;
        return Response.json({ id: 123, login: "octocat" });
      }));
      try {
        await expect(resolveGitHubOperationCredentials(db, input)).rejects.toMatchObject({ status: 409 });
        await db.update(toolConnections).set(change === "consent" ? { config }
          : change === "authKind" ? { authKind: "oauth" } : { transport: "rest_api" })
          .where(eq(toolConnections.id, selected.connectionId));
        release();
        await lockTask;
        vi.stubGlobal("fetch", vi.fn(async () => Response.json({ id: 123, login: "octocat" })));
        expect(await resolveGitHubOperationCredentials(db, input)).toMatchObject({ status: "unavailable", env: {} });
      } finally {
        release(); await lockTask; vi.unstubAllGlobals(); await locker.$client.end({ timeout: 1 });
      }
    }, 15_000);
    it("denies issue-only PAT access before resolving secrets", async () => {
      const input = await seed(), selected = await patGrant(input);
      await db.update(issues).set({ responsibleUserId: "A", assigneeAgentId: input.agentId }).where(eq(issues.id, input.issueId));
      await db.update(toolConnections).set({ config: { sourceTemplateKey: "github", connectionMethodKey: "mcp-key",
        githubPatGitAccess: { enabled: true, grantId: selected.id } } }).where(eq(toolConnections.id, selected.connectionId));
      await db.update(connectionGrants).set({ providerTenant: null,
        credentialSecretRefs: [{ secretId: selected.secretId, configPath: "credentials.authorization", versionSelector: "latest" }],
      }).where(eq(connectionGrants.id, selected.id));
      const fetchMock = vi.fn(async () => Response.json({ id: 123, login: "octocat" }));
      vi.stubGlobal("fetch", fetchMock);
      vault.resolveUserSecretValue.mockClear();
      try {
        await expect(createIssueGitRemoteAuthProvider(db, input.companyId, input.issueId)("https://github.com/example/repo")).rejects.toThrow();
        expect(vault.resolveUserSecretValue).not.toHaveBeenCalled();
        expect(fetchMock).not.toHaveBeenCalled();
      } finally { vi.unstubAllGlobals(); }
    });
    it("rejects PAT finalization inside a nested transaction", async () => {
      const input = await seed(), selected = await patGrant(input);
      await db.update(toolConnections).set({ config: { sourceTemplateKey: "github", connectionMethodKey: "mcp-key",
        githubPatGitAccess: { enabled: true, grantId: selected.id } } }).where(eq(toolConnections.id, selected.connectionId));
      await db.update(connectionGrants).set({ providerTenant: null,
        credentialSecretRefs: [{ secretId: selected.secretId, configPath: "credentials.authorization", versionSelector: "latest" }],
      }).where(eq(connectionGrants.id, selected.id));
      const fetchMock = vi.fn(async () => Response.json({ id: 123, login: "octocat" }));
      vi.stubGlobal("fetch", fetchMock);
      vault.resolveUserSecretValue.mockClear();
      try {
        await expect(db.transaction(tx => resolveGitHubOperationCredentials(tx as unknown as typeof db, input))).rejects.toMatchObject({ status: 409 });
        expect(vault.resolveUserSecretValue).not.toHaveBeenCalled();
        expect(fetchMock).not.toHaveBeenCalled();
      } finally { vi.unstubAllGlobals(); }
    });
    it("preserves nested OAuth credential resolution", async () => {
      const input = await seed(), selected = await grant(input, "A");
      expect(await db.transaction(tx => resolveGitHubOperationCredentials(tx as unknown as typeof db, input)))
        .toMatchObject({ status: "available", grantId: selected.id });
    });
    it("returns a sanitized retryable conflict on final snapshot serialization failure", async () => {
      const input = await seed(), selected = await patGrant(input);
      await db.update(toolConnections).set({ config: { sourceTemplateKey: "github", connectionMethodKey: "mcp-key",
        githubPatGitAccess: { enabled: true, grantId: selected.id } } }).where(eq(toolConnections.id, selected.connectionId));
      await db.update(connectionGrants).set({ providerTenant: null,
        credentialSecretRefs: [{ secretId: selected.secretId, configPath: "credentials.authorization", versionSelector: "latest" }],
      }).where(eq(connectionGrants.id, selected.id));
      const transaction = db.transaction.bind(db);
      let final = false;
      const spy = vi.spyOn(db, "transaction").mockImplementation(((operation, options) => {
        if (final) {
          expect(options).toMatchObject({ isolationLevel: "repeatable read", accessMode: "read write" });
          return Promise.reject({ cause: { code: "40001", message: "synthetic-sensitive-error" } });
        }
        return transaction(operation, options);
      }) as typeof db.transaction);
      vi.stubGlobal("fetch", vi.fn(async () => { final = true; return Response.json({ id: 123, login: "octocat" }); }));
      try {
        const error = await resolveGitHubOperationCredentials(db, input).catch(value => value);
        expect(error).toMatchObject({ status: 409 });
        expect(JSON.stringify(error)).not.toContain("synthetic-sensitive-error");
        expect((await db.select().from(runIdentityContexts).where(eq(runIdentityContexts.runId, input.runId)))[0].github?.status).not.toBe("available");
      } finally { spy.mockRestore(); vi.unstubAllGlobals(); }
    });
    it.each(["cancel", "pending", "switch", "responsible", "trust", "ambiguity"] as const)("rejects PAT export when %s changes during identity verification", async change => {
      const input = await seed(), selected = await patGrant(input);
      await db.update(toolConnections).set({ config: { sourceTemplateKey: "github", connectionMethodKey: "mcp-key",
        githubPatGitAccess: { enabled: true, grantId: selected.id } } }).where(eq(toolConnections.id, selected.connectionId));
      await db.update(connectionGrants).set({ providerTenant: null,
        credentialSecretRefs: [{ secretId: selected.secretId, configPath: "credentials.authorization", versionSelector: "latest" }],
      }).where(eq(connectionGrants.id, selected.id));
      vi.stubGlobal("fetch", vi.fn(async () => {
        if (change === "cancel") await db.update(heartbeatRuns).set({ status: "cancelled" }).where(eq(heartbeatRuns.id, input.runId));
        if (change === "switch") await switchTo(input, "B");
        if (change === "responsible") await db.update(heartbeatRuns).set({ responsibleUserId: "B" }).where(eq(heartbeatRuns.id, input.runId));
        if (change === "pending") {
          const messageId = randomUUID();
          await db.insert(issueComments).values({ id: messageId, companyId: input.companyId, issueId: input.issueId, authorUserId: "B", body: "Pending instruction" });
          await reserveSteeredIdentity(db, { ...input, messageId });
        }
        if (change === "trust") await db.update(issues).set({ executionPolicy: { authorizationPolicy: { trustPreset: LOW_TRUST_REVIEW_PRESET,
          trustBoundary: { mode: LOW_TRUST_REVIEW_PRESET, companyId: input.companyId, rootIssueId: input.issueId,
            issueIds: [input.issueId], allowedAgentIds: [input.agentId], allowedToolClasses: ["git.read"] } } } }).where(eq(issues.id, input.issueId));
        if (change === "ambiguity") await grant(input, "A");
        return Response.json({ id: 123, login: "octocat" });
      }));
      try {
        const result = resolveGitHubOperationCredentials(db, input);
        if (change === "cancel" || change === "pending" || change === "switch" || change === "responsible") {
          await expect(result).rejects.toMatchObject({ status: change === "cancel" ? 403 : 409 });
        } else {
          expect(await result).toMatchObject({ status: "unavailable", env: {} });
        }
      } finally { vi.unstubAllGlobals(); }
    });
    it("revalidates PAT completion against the completed run without admitting cancelled runs", async () => {
      const input = await seed(), selected = await patGrant(input);
      await db.update(heartbeatRuns).set({ nativeIssueId: input.issueId, status: "succeeded" }).where(eq(heartbeatRuns.id, input.runId));
      await db.update(toolConnections).set({ config: { sourceTemplateKey: "github", connectionMethodKey: "mcp-key",
        githubPatGitAccess: { enabled: true, grantId: selected.id } } }).where(eq(toolConnections.id, selected.connectionId));
      await db.update(connectionGrants).set({ providerTenant: null,
        credentialSecretRefs: [{ secretId: selected.secretId, configPath: "credentials.authorization", versionSelector: "latest" }],
      }).where(eq(connectionGrants.id, selected.id));
      const fetchMock = vi.fn(async () => Response.json({ id: 123, login: "octocat" }));
      vi.stubGlobal("fetch", fetchMock);
      try {
        expect(await resolveGitHubCompletionCredentials(db, input)).toMatchObject({ status: "available", grantId: selected.id });
        fetchMock.mockImplementationOnce(async () => {
          await db.update(heartbeatRuns).set({ status: "cancelled" }).where(eq(heartbeatRuns.id, input.runId));
          return Response.json({ id: 123, login: "octocat" });
        });
        await expect(resolveGitHubCompletionCredentials(db, input)).rejects.toMatchObject({ status: 403 });
        await expect(resolveGitHubCompletionCredentials(db, input)).rejects.toThrow();
      } finally { vi.unstubAllGlobals(); }
    });
    it("resolves an explicitly opted-in GitHub PAT through the native broker", async () => {
      const input = await seed(), selected = await patGrant(input);
      await db.update(toolConnections).set({
        config: { sourceTemplateKey: "github", connectionMethodKey: "mcp-key",
          githubPatGitAccess: { enabled: true, grantId: selected.id } },
      }).where(eq(toolConnections.id, selected.connectionId));
      await db.update(connectionGrants).set({
        providerTenant: null,
        credentialSecretRefs: [{ secretId: selected.secretId, configPath: "credentials.authorization", versionSelector: "latest" }],
      }).where(eq(connectionGrants.id, selected.id));
      const fetchMock = vi.fn(async () => Response.json({ id: 123, login: "octocat" }));
      vi.stubGlobal("fetch", fetchMock);
      try {
        const result = await resolveGitHubOperationCredentials(db, input);
        expect(result).toMatchObject({ status: "available", login: "octocat", grantId: selected.id, connectionId: selected.connectionId });
        expect(result.env.GH_TOKEN).toBe("test-token-A");
        expect(fetchMock).toHaveBeenCalledWith("https://api.github.com/user", expect.objectContaining({
          redirect: "error", headers: expect.objectContaining({ Authorization: "Bearer test-token-A" }),
        }));
      } finally {
        vi.unstubAllGlobals();
      }
    });
    it("rejects PAT consent revoked before the final snapshot while the run row is locked", async () => {
      const input = await seed(), selected = await patGrant(input);
      const config = { sourceTemplateKey: "github", connectionMethodKey: "mcp-key" };
      await db.update(toolConnections).set({ config: { ...config,
        githubPatGitAccess: { enabled: true, grantId: selected.id } } }).where(eq(toolConnections.id, selected.connectionId));
      await db.update(connectionGrants).set({ providerTenant: null,
        credentialSecretRefs: [{ secretId: selected.secretId, configPath: "credentials.authorization", versionSelector: "latest" }],
      }).where(eq(connectionGrants.id, selected.id));
      const locker = createDb(external ?? database!.connectionString);
      let release!: () => void, acquired!: () => void;
      const held = new Promise<void>(resolve => { release = resolve; });
      const locked = new Promise<void>(resolve => { acquired = resolve; });
      let lockTask: Promise<unknown> | undefined;
      vi.stubGlobal("fetch", vi.fn(async () => {
        lockTask = locker.transaction(async tx => {
          await tx.select({ id: heartbeatRuns.id }).from(heartbeatRuns).where(eq(heartbeatRuns.id, input.runId)).for("update");
          acquired();
          await held;
        });
        await locked;
        await db.update(toolConnections).set({ config }).where(eq(toolConnections.id, selected.connectionId));
        return Response.json({ id: 123, login: "octocat" });
      }));
      try {
        expect(await resolveGitHubOperationCredentials(db, input)).toMatchObject({ status: "unavailable", env: {} });
      } finally {
        release();
        await lockTask;
        vi.unstubAllGlobals();
        await locker.$client.end({ timeout: 1 });
      }
    }, 15_000);
    it("fails closed for PAT consent, owner, status, ambiguity and identity failures", async () => {
      const input = await seed(), selected = await patGrant(input);
      const config = { sourceTemplateKey: "github", connectionMethodKey: "mcp-key" };
      const consent = { enabled: true, grantId: selected.id };
      await db.update(connectionGrants).set({
        providerTenant: null,
        credentialSecretRefs: [{ secretId: selected.secretId, configPath: "credentials.authorization", versionSelector: "latest" }],
      }).where(eq(connectionGrants.id, selected.id));
      const fetchMock = vi.fn(async () => Response.json({ id: 123, login: "octocat" }));
      vi.stubGlobal("fetch", fetchMock);
      const resolve = () => resolveGitHubOperationCredentials(db, input);
      const setConfig = (value: Record<string, unknown>) => db.update(toolConnections).set({ config: value }).where(eq(toolConnections.id, selected.connectionId));
      try {
        for (const value of [config, { ...config, githubPatGitAccess: { ...consent, enabled: false } },
          { ...config, githubPatGitAccess: { ...consent, grantId: randomUUID() } },
          { ...config, connectionMethodKey: "managed", githubPatGitAccess: consent }]) {
          await setConfig(value);
          vault.resolveUserSecretValue.mockClear();
          expect(await resolve()).toMatchObject({ status: "unavailable", env: {} });
          expect(vault.resolveUserSecretValue).not.toHaveBeenCalled();
        }
        await setConfig({ ...config, githubPatGitAccess: consent });
        await db.update(companySecrets).set({ ownerUserId: "B" }).where(eq(companySecrets.id, selected.secretId));
        expect(await resolve()).toMatchObject({ status: "unavailable", env: {} });
        await db.update(companySecrets).set({ ownerUserId: "A" }).where(eq(companySecrets.id, selected.secretId));
        await db.update(companySecrets).set({ status: "disabled" }).where(eq(companySecrets.id, selected.secretId));
        expect(await resolve()).toMatchObject({ status: "unavailable", env: {} });
        await db.update(companySecrets).set({ status: "active" }).where(eq(companySecrets.id, selected.secretId));
        await db.update(companyMemberships).set({ status: "inactive" }).where(eq(companyMemberships.companyId, input.companyId));
        expect(await resolve()).toMatchObject({ status: "unavailable", env: {} });
        await db.update(companyMemberships).set({ status: "active" }).where(eq(companyMemberships.companyId, input.companyId));
        await db.update(toolConnections).set({ enabled: false }).where(eq(toolConnections.id, selected.connectionId));
        expect(await resolve()).toMatchObject({ status: "unavailable", env: {} });
        await db.update(toolConnections).set({ enabled: true }).where(eq(toolConnections.id, selected.connectionId));
        for (const status of ["revoked", "expired"] as const) {
          await db.update(connectionGrants).set({ status }).where(eq(connectionGrants.id, selected.id));
          expect(await resolve()).toMatchObject({ status: "unavailable", env: {} });
        }
        await db.update(connectionGrants).set({ status: "active" }).where(eq(connectionGrants.id, selected.id));
        for (const response of [
          new Response("secret-provider-body", { status: 401 }),
          Response.json({ id: 0, login: "octocat" }),
          Response.json({ id: 1, login: "bad\nlogin" }),
          new Response("not-json"),
        ]) {
          fetchMock.mockResolvedValueOnce(response);
          const result = await resolve();
          expect(result).toMatchObject({ status: "unavailable", env: {} });
          expect(JSON.stringify(result)).not.toContain("secret-provider-body");
          expect(JSON.stringify(result)).not.toContain("test-token-A");
        }
        fetchMock.mockRejectedValueOnce(new Error("test-token-A"));
        expect(JSON.stringify(await resolve())).not.toContain("test-token-A");
        fetchMock.mockImplementationOnce(async () => {
          await setConfig(config);
          return Response.json({ id: 123, login: "octocat" });
        });
        expect(await resolve()).toMatchObject({ status: "unavailable", env: {} });
        await setConfig({ ...config, githubPatGitAccess: consent });
        await grant(input, "A");
        expect(await resolve()).toMatchObject({ status: "unavailable", env: {} });
      } finally { vi.unstubAllGlobals(); }
    });
    it("denies PAT export before secret resolution in low-trust runs", async () => {
      const input = await seed(), selected = await patGrant(input);
      await db.update(toolConnections).set({ config: { sourceTemplateKey: "github", connectionMethodKey: "mcp-key",
        githubPatGitAccess: { enabled: true, grantId: selected.id } } }).where(eq(toolConnections.id, selected.connectionId));
      await db.update(connectionGrants).set({ providerTenant: null,
        credentialSecretRefs: [{ secretId: selected.secretId, configPath: "credentials.authorization", versionSelector: "latest" }],
      }).where(eq(connectionGrants.id, selected.id));
      await db.update(issues).set({ executionPolicy: { authorizationPolicy: { trustPreset: LOW_TRUST_REVIEW_PRESET,
        trustBoundary: { mode: LOW_TRUST_REVIEW_PRESET, companyId: input.companyId, rootIssueId: input.issueId,
          issueIds: [input.issueId], allowedAgentIds: [input.agentId], allowedToolClasses: ["git.read"] } } } }).where(eq(issues.id, input.issueId));
      const fetchMock = vi.fn();
      vi.stubGlobal("fetch", fetchMock);
      vault.resolveUserSecretValue.mockClear();
      try {
        expect(await resolveGitHubOperationCredentials(db, input)).toMatchObject({ status: "unavailable", env: {} });
        expect(vault.resolveUserSecretValue).not.toHaveBeenCalled();
        expect(fetchMock).not.toHaveBeenCalled();
      } finally { vi.unstubAllGlobals(); }
    });
    it("only allows the personal grant owner to enable PAT consent through connection updates", async () => {
      const input = await seed(), selected = await patGrant(input);
      const config = { sourceTemplateKey: "github", connectionMethodKey: "mcp-key", url: "https://api.githubcopilot.com/mcp/" };
      await db.update(toolConnections).set({ config, transportConfig: config }).where(eq(toolConnections.id, selected.connectionId));
      await db.update(connectionGrants).set({ providerTenant: null,
        credentialSecretRefs: [{ secretId: selected.secretId, configPath: "credentials.authorization", versionSelector: "latest" }],
      }).where(eq(connectionGrants.id, selected.id));
      const svc = toolAccessService(db, { remoteHttpEndpointLookup: async () => [{ address: "8.8.8.8", family: 4 }] });
      const context = (actor: ConnectionManagementContext["actor"]) => ({ actor, reauthorize: vi.fn(async () => {}) }) as unknown as ConnectionManagementContext;
      const owner = context({ type: "board", userId: "A" });
      const consent = { enabled: true, grantId: selected.id };
      const optedIn = { ...config, githubPatGitAccess: consent };
      await db.update(toolConnections).set({ authKind: "oauth" }).where(eq(toolConnections.id, selected.connectionId));
      await expect(svc.updateConnection(selected.connectionId, { config: optedIn }, owner)).rejects.toThrow();
      await db.update(toolConnections).set({ authKind: "api_key", transport: "rest_api" }).where(eq(toolConnections.id, selected.connectionId));
      await expect(svc.updateConnection(selected.connectionId, { config: optedIn }, owner)).rejects.toThrow();
      await db.update(toolConnections).set({ transport: "mcp_remote" }).where(eq(toolConnections.id, selected.connectionId));
      for (const actor of [undefined, context({ type: "board", userId: "B", isInstanceAdmin: true }),
        context({ type: "agent", onBehalfOfUserId: "A" })]) {
        for (const key of ["config", "transportConfig"] as const) {
          await expect(svc.updateConnection(selected.connectionId, { [key]: optedIn }, actor)).rejects.toThrow();
        }
      }
      await expect(svc.updateConnection(selected.connectionId, { config, transportConfig: optedIn }, owner)).rejects.toThrow();
      await expect(svc.updateConnection(selected.connectionId, { config: { ...optedIn, githubPatGitAccess: { ...consent, grantId: randomUUID() } } }, owner)).rejects.toThrow();
      const create = { name: "injected", transport: "mcp_remote" as const, connectionPurpose: "tool" as const,
        authKind: "none" as const, ownership: "customer" as const, connectionKind: "managed" as const, credentialSecretRefs: [] };
      await expect(svc.createConnection(input.companyId, { ...create, config: optedIn })).rejects.toThrow();
      await expect(svc.createConnection(input.companyId, { ...create, config, transportConfig: optedIn })).rejects.toThrow();
      expect((await svc.updateConnection(selected.connectionId, { config: optedIn }, owner)).config?.githubPatGitAccess).toEqual(consent);
      expect((await svc.updateConnection(selected.connectionId, { name: "renamed" })).config?.githubPatGitAccess).toEqual(consent);
      const pause = context({ type: "board", userId: "B" });
      pause.reauthorize = async () => { await db.update(toolConnections).set({ enabled: false, status: "disabled" }).where(eq(toolConnections.id, selected.connectionId)); };
      await svc.updateConnection(selected.connectionId, { name: "after pause" }, pause);
      expect((await db.select().from(toolConnections).where(eq(toolConnections.id, selected.connectionId)))[0]).toMatchObject({ enabled: false, status: "disabled" });
      const concurrent = context({ type: "board", userId: "B" });
      concurrent.reauthorize = async () => { await db.update(toolConnections).set({ config }).where(eq(toolConnections.id, selected.connectionId)); };
      await expect(svc.updateConnection(selected.connectionId, { name: "stale update" }, concurrent)).rejects.toThrow("changed");
      expect((await db.select().from(toolConnections).where(eq(toolConnections.id, selected.connectionId)))[0].config.githubPatGitAccess).toBeUndefined();
      await svc.updateConnection(selected.connectionId, { config: optedIn }, owner);
      expect((await svc.updateConnection(selected.connectionId, { config }, context({ type: "board", userId: "B" }))).config?.githubPatGitAccess).toBeUndefined();
      await expect(svc.updateConnection(selected.connectionId, { config: optedIn }, context({ type: "board", userId: "B" }))).rejects.toThrow();
    });
    it.each(["config", "transportConfig"] as const)("reads only current GitHub identity connections via %s", async location => {
      const input = await seed(), selected = await grant(input, "A");
      const [connection] = await db.select().from(toolConnections).where(eq(toolConnections.id, selected.connectionId));
      await db.update(toolConnections).set({ config: {}, transportConfig: {}, [location]: { sourceTemplateKey: "github" } })
        .where(eq(toolConnections.id, selected.connectionId));
      const payload = "unrelated-connection-config🙂".repeat(10_000);
      const irrelevant = [null, true, 42, ["github"], { name: "github" }, "GitHub", " github ", "other"].map(sourceTemplateKey => {
        const id = randomUUID();
        return { id, companyId: input.companyId, applicationId: connection.applicationId, name: id, uid: id,
          transport: "mcp_remote" as const, config: { sourceTemplateKey, payload }, transportConfig: { sourceTemplateKey } };
      });
      await db.insert(toolConnections).values(irrelevant);
      const observed = createDb(external ?? database!.connectionString), events: Array<Record<string, unknown>> = [], now = Date.now();
      const capture = createFullDatabaseResponseCapture({ start: now - 100, end: now + 59_000 }, event => events.push(event));
      installDatabaseResponseCapture(observed, { toolConnections }, capture);
      try {
        expect(await resolveManagedGitHubIdentitySelection(observed, input.companyId, { agentId: input.agentId, responsibleUserId: "A" }))
          .toMatchObject({ configured: true, grant: { id: selected.id } });
        capture.flush();
        const reads = events.filter(event => event.table === "tool_connections" && event.operation === "select");
        expect(reads).toHaveLength(1);
        expect(reads[0].rows).toBe(1);
        expect(reads[0].responseValueBytes).toBeLessThan(8192);
        await db.update(toolConnections).set({ enabled: false }).where(eq(toolConnections.id, selected.connectionId));
        expect((await resolveManagedGitHubIdentitySelection(observed, input.companyId, { agentId: input.agentId, responsibleUserId: "A" })).grant)
          .toBeUndefined();
        await db.update(toolConnections).set({ [location]: { sourceTemplateKey: "other" } }).where(eq(toolConnections.id, selected.connectionId));
        expect(await resolveManagedGitHubIdentitySelection(observed, input.companyId, { agentId: input.agentId, responsibleUserId: "A" }))
          .toEqual({ configured: false });
        expect(await resolveManagedGitHubIdentitySelection(observed, randomUUID(), { agentId: input.agentId, responsibleUserId: "A" }))
          .toEqual({ configured: false });
        const saved = await db.select().from(toolConnections).where(eq(toolConnections.companyId, input.companyId));
        for (const row of irrelevant) expect(saved.find(candidate => candidate.id === row.id)?.config).toEqual(row.config);
      } finally { capture.flush(); await observed.$client.end(); }
    });

    it("resolves current GitHub credentials without transferring execution snapshots", async () => {
      const input = await seed(), selected = await grant(input, "A");
      const payload = "github-credential-saved-input🙂".repeat(25_000);
      await db.update(heartbeatRuns).set({ contextSnapshot: { issueId: input.issueId, prompt: payload },
        runnerProfileJson: { nativeExecutionInput: { savedInput: payload }, savedInput: payload },
        resultJson: { stdout: payload }, stdoutExcerpt: payload, stderrExcerpt: payload,
      }).where(eq(heartbeatRuns.id, input.runId));
      const [before] = await db.select().from(heartbeatRuns).where(eq(heartbeatRuns.id, input.runId));
      const observed = createDb(external ?? database!.connectionString), events: Array<Record<string, unknown>> = [], now = Date.now();
      const capture = createFullDatabaseResponseCapture({ start: now - 100, end: now + 59_000 }, event => events.push(event));
      installDatabaseResponseCapture(observed, { heartbeatRuns }, capture);
      try {
        expect(await resolveGitHubOperationCredentials(observed, input)).toMatchObject({
          status: "available", login: "A", grantId: selected.id,
        });
        capture.flush();
        const reads = events.filter(event => event.table === "heartbeat_runs" && event.operation === "select");
        expect(reads.length).toBeGreaterThan(0);
        expect(reads.reduce((bytes, event) => bytes + Number(event.responseValueBytes), 0)).toBeLessThan(8192);
        expect(JSON.stringify(events)).not.toContain("github-credential-saved-input");
        expect((await db.select().from(heartbeatRuns).where(eq(heartbeatRuns.id, input.runId)))[0]).toEqual(before);
        const full = await captureRunIdentity(observed, input);
        expect(full.run.runnerProfileJson).toEqual(before.runnerProfileJson);
        expect(full.run.resultJson).toEqual(before.resultJson);
        expect(full.run.contextSnapshot).toEqual(before.contextSnapshot);
        await db.update(connectionGrants).set({ status: "revoked" }).where(eq(connectionGrants.id, selected.id));
        expect(await resolveGitHubOperationCredentials(observed, input)).toMatchObject({ status: "unavailable" });
      } finally { capture.flush(); await observed.$client.end(); }
    });

    it("resolves A → B → A without retaining tokens, and records only redacted diagnostics", async () => {
      const input = await seed();
      await grant(input, "A");
      await grant(input, "B");
      for (const user of ["A", "B", "A"]) {
        await switchTo(input, user);
        const result = await resolveGitHubOperationCredentials(db, input);
        expect(result).toMatchObject({
          status: "available",
          login: user,
          source: "personal",
        });
        expect(result.env.GH_TOKEN).toBe(`test-token-${user}`);
        expect(result.env.GIT_AUTHOR_EMAIL).toBe(
          `${user}+${user}@users.noreply.github.com`,
        );
      }
      const history = await db
        .select()
        .from(runIdentityContexts)
        .where(eq(runIdentityContexts.runId, input.runId));
      expect(JSON.stringify(history)).not.toContain("test-token-");
    });
    it("writes the GitHub summary only when it changes", async () => {
      const input = await seed();
      const selected = await grant(input, "A");
      const update = vi.spyOn(db, "update");
      const summaryWrites = () => update.mock.calls.filter(([table]) => table === runIdentityContexts).length;
      const stored = async () => (await db.select().from(runIdentityContexts)
        .where(eq(runIdentityContexts.runId, input.runId)))[0].github;
      try {
        expect(await resolveGitHubOperationCredentials(db, input)).toMatchObject({ status: "available", grantId: selected.id });
        expect(summaryWrites()).toBe(1);
        expect(await stored()).toMatchObject({ status: "available", login: "A", grantId: selected.id });
        for (let call = 0; call < 3; call++) {
          expect(await resolveGitHubOperationCredentials(db, input)).toMatchObject({ status: "available", grantId: selected.id });
        }
        expect(summaryWrites()).toBe(1);
        await db.update(connectionGrants).set({ status: "revoked" }).where(eq(connectionGrants.id, selected.id));
        for (let call = 0; call < 2; call++) {
          expect(await resolveGitHubOperationCredentials(db, input)).toMatchObject({ status: "unavailable" });
        }
        expect(summaryWrites()).toBe(2);
        expect(await stored()).toMatchObject({ status: "unavailable" });
        await db.update(issues).set({ executionPolicy: { authorizationPolicy: { trustPreset: LOW_TRUST_REVIEW_PRESET,
          trustBoundary: { mode: LOW_TRUST_REVIEW_PRESET, companyId: input.companyId, rootIssueId: input.issueId,
            issueIds: [input.issueId], allowedAgentIds: [input.agentId], allowedToolClasses: ["git.read", "github.pr.read"] } } } })
          .where(eq(issues.id, input.issueId));
        for (let call = 0; call < 2; call++) {
          expect(await resolveGitHubOperationCredentials(db, input)).toMatchObject({
            status: "unavailable", reason: expect.stringContaining("low-trust"),
          });
        }
        expect(summaryWrites()).toBe(3);
        expect(await stored()).toMatchObject({ status: "unavailable", reason: expect.stringContaining("low-trust") });
      } finally {
        update.mockRestore();
      }
    });
    it("returns no credential for unconnected users, removed membership, or ambiguous personal accounts", async () => {
      const input = await seed();
      await grant(input, "A");
      await switchTo(input, "B");
      expect((await resolveGitHubOperationCredentials(db, input)).env).toEqual(
        {},
      );
      await switchTo(input, "A");
      await db
        .update(companyMemberships)
        .set({ status: "inactive" })
        .where(eq(companyMemberships.companyId, input.companyId));
      expect((await resolveGitHubOperationCredentials(db, input)).status).toBe(
        "unavailable",
      );
      await db
        .update(companyMemberships)
        .set({ status: "active" })
        .where(eq(companyMemberships.companyId, input.companyId));
      const differentAccount = await grant(input, "A");
      await db
        .update(connectionGrants)
        .set({
          providerTenant: {
            github: {
              userId: "other-github-id",
              login: "A",
              installationCount: 1,
              repositoryCount: 1,
              repositorySelection: "selected",
              installationIds: ["1"],
              installationOwnerLogins: ["A"],
            },
          },
        })
        .where(eq(connectionGrants.id, differentAccount.id));
      expect(
        (await resolveGitHubOperationCredentials(db, input)).reason,
      ).toMatch(/More than one/);
      await expect(
        resolveGitHubOperationCredentials(db, {
          ...input,
          companyId: randomUUID(),
        }),
      ).rejects.toThrow();
    });
    it.each([true, false])(
      "prefers the healthy duplicate regardless of grant age (%s)",
      async (healthyNewer) => {
        const input = await seed();
        const healthy = await grant(input, "A");
        const broken = await grant(input, "A");
        await db
          .update(toolConnections)
          .set({ healthStatus: "ok" })
          .where(eq(toolConnections.id, healthy.connectionId));
        await db
          .update(toolConnections)
          .set({
            healthStatus: "error",
            healthMessage: "GitHub access changed during refresh. Try again.",
          })
          .where(eq(toolConnections.id, broken.connectionId));
        await db
          .update(connectionGrants)
          .set({
            createdAt: new Date(healthyNewer ? "2026-02-01" : "2026-01-01"),
          })
          .where(eq(connectionGrants.id, healthy.id));
        await db
          .update(connectionGrants)
          .set({
            createdAt: new Date(healthyNewer ? "2026-01-01" : "2026-02-01"),
          })
          .where(eq(connectionGrants.id, broken.id));
        expect(
          await resolveGitHubOperationCredentials(db, input),
        ).toMatchObject({
          status: "available",
          connectionId: healthy.connectionId,
          grantId: healthy.id,
          authenticationMode: "managed",
        });
      },
    );

    it("retries credential acquisition once using another grant for the same account", async () => {
      const input = await seed();
      const older = await grant(input, "A");
      const newer = await grant(input, "A");
      await db
        .update(connectionGrants)
        .set({ createdAt: new Date("2026-01-01") })
        .where(eq(connectionGrants.id, older.id));
      await db
        .update(connectionGrants)
        .set({ createdAt: new Date("2026-02-01") })
        .where(eq(connectionGrants.id, newer.id));
      vault.resolveUserSecretValue.mockRejectedValueOnce(
        new Error("secret provider failed"),
      );
      expect(await resolveGitHubOperationCredentials(db, input)).toMatchObject({
        status: "available",
        grantId: older.id,
      });
    });

    it("uses one stable grant when the same person connects the same GitHub account twice", async () => {
      const input = await seed();
      const first = await grant(input, "A");
      const second = await grant(input, "A");
      await db
        .update(connectionGrants)
        .set({
          createdAt: new Date("2026-01-01"),
          updatedAt: new Date("2027-01-01"),
        })
        .where(eq(connectionGrants.id, first.id));
      await db
        .update(connectionGrants)
        .set({ createdAt: new Date("2026-02-01") })
        .where(eq(connectionGrants.id, second.id));
      const context = { ...input, responsibleUserId: "A" };
      expect(
        (
          await resolveManagedGitHubIdentitySelection(
            db,
            input.companyId,
            context,
          )
        ).grant?.id,
      ).toBe(second.id);
      expect(await resolveGitHubOperationCredentials(db, input)).toMatchObject({
        status: "available",
        login: "A",
        source: "personal",
      });
      const connections = [first, second].map((row) => ({
        id: row.connectionId,
        config: { sourceTemplateKey: "github" },
      }));
      expect(
        await filterResolvedGitHubConnectionsForRun({
          db,
          ...context,
          connections,
        }),
      ).toEqual([connections[1]]);
      // A newer webhook on the old connection must not change the selected policy.
      await db
        .update(connectionGrants)
        .set({ updatedAt: new Date("2028-01-01") })
        .where(eq(connectionGrants.id, first.id));
      expect(
        (
          await resolveManagedGitHubIdentitySelection(
            db,
            input.companyId,
            context,
          )
        ).grant?.id,
      ).toBe(second.id);
      await db
        .update(connectionGrants)
        .set({ status: "revoked" })
        .where(eq(connectionGrants.id, second.id));
      expect(
        (
          await resolveManagedGitHubIdentitySelection(
            db,
            input.companyId,
            context,
          )
        ).grant?.id,
      ).toBe(first.id);
      await db
        .update(toolConnections)
        .set({ enabled: false })
        .where(eq(toolConnections.id, first.connectionId));
      expect(await resolveGitHubOperationCredentials(db, input)).toMatchObject({
        status: "unavailable",
        env: {},
      });
    });
    it("does not conflate missing GitHub account IDs or another agent's connection audience", async () => {
      const input = await seed();
      const first = await grant(input, "A");
      const duplicate = await grant(input, "A");
      await db
        .update(connectionGrants)
        .set({ providerTenant: null })
        .where(eq(connectionGrants.id, duplicate.id));
      expect(await resolveGitHubOperationCredentials(db, input)).toMatchObject({
        status: "unavailable",
        env: {},
      });
      await db
        .update(toolConnectionInstalls)
        .set({ targetId: randomUUID() })
        .where(eq(toolConnectionInstalls.connectionId, duplicate.connectionId));
      expect(
        (
          await resolveManagedGitHubIdentitySelection(db, input.companyId, {
            ...input,
            responsibleUserId: "A",
          })
        ).grant?.id,
      ).toBe(first.id);
      await switchTo(input, "B");
      expect((await resolveGitHubOperationCredentials(db, input)).env).toEqual(
        {},
      );
    });
    it.each([
      "missing-ref",
      "disabled-secret",
      "missing-secret",
      "wrong-owner",
      "disabled-definition",
      "no-repositories",
    ])(
      "ignores an incomplete newer duplicate when the same account has an eligible grant (%s)",
      async (problem) => {
        const input = await seed();
        const first = await grant(input, "A");
        const second = await grant(input, "A");
        await db
          .update(connectionGrants)
          .set({ createdAt: new Date("2026-01-01") })
          .where(eq(connectionGrants.id, first.id));
        await db
          .update(connectionGrants)
          .set({ createdAt: new Date("2026-02-01") })
          .where(eq(connectionGrants.id, second.id));
        if (problem === "missing-ref")
          await db
            .update(connectionGrants)
            .set({ credentialSecretRefs: [] })
            .where(eq(connectionGrants.id, second.id));
        if (problem === "disabled-secret")
          await db
            .update(companySecrets)
            .set({ status: "disabled" })
            .where(eq(companySecrets.id, second.secretId));
        if (problem === "disabled-definition")
          await db
            .update(userSecretDefinitions)
            .set({ status: "disabled" })
            .where(eq(userSecretDefinitions.id, second.definitionId));
        if (problem === "missing-secret")
          await db
            .delete(companySecrets)
            .where(eq(companySecrets.id, second.secretId));
        if (problem === "wrong-owner")
          await db
            .update(companySecrets)
            .set({ ownerUserId: "B" })
            .where(eq(companySecrets.id, second.secretId));
        if (problem === "no-repositories")
          await db
            .update(connectionGrants)
            .set({
              providerTenant: {
                github: {
                  userId: "A",
                  login: "A",
                  installationCount: 0,
                  repositoryCount: 0,
                  repositorySelection: "none",
                  installationIds: [],
                  installationOwnerLogins: [],
                },
              },
            })
            .where(eq(connectionGrants.id, second.id));
        expect(
          (
            await resolveManagedGitHubIdentitySelection(db, input.companyId, {
              ...input,
              responsibleUserId: "A",
            })
          ).grant?.id,
        ).toBe(first.id);
        expect(
          await resolveGitHubOperationCredentials(db, input),
        ).toMatchObject({ status: "available", login: "A" });
        const connections = [first, second].map((row) => ({
          id: row.connectionId,
          config: { sourceTemplateKey: "github" },
        }));
        expect(
          await filterResolvedGitHubConnectionsForRun({
            db,
            ...input,
            responsibleUserId: "A",
            connections,
          }),
        ).toEqual([connections[0]]);
      },
    );
    it("retains dedicated override semantics when the dedicated account has duplicate grants", async () => {
      const input = await seed();
      await grant(input, "A");
      const first = await grant(input, "robot", true);
      const second = await grant(input, "robot", true);
      expect(await resolveGitHubOperationCredentials(db, input)).toMatchObject({
        status: "available",
        source: "dedicated",
        login: "robot",
      });
      await db
        .update(connectionGrants)
        .set({ status: "revoked" })
        .where(eq(connectionGrants.id, first.id));
      expect(await resolveGitHubOperationCredentials(db, input)).toMatchObject({
        status: "available",
        source: "dedicated",
        login: "robot",
      });
      await db
        .update(connectionGrants)
        .set({ status: "revoked" })
        .where(eq(connectionGrants.id, second.id));
      expect(await resolveGitHubOperationCredentials(db, input)).toMatchObject({
        status: "unavailable",
        source: "dedicated",
        env: {},
      });
    });
    it("honors dedicated overrides and never substitutes personal credentials when revoked or disabled", async () => {
      const input = await seed();
      await grant(input, "A");
      const dedicated = await grant(input, "robot", true);
      expect(await resolveGitHubOperationCredentials(db, input)).toMatchObject({
        status: "available",
        source: "dedicated",
        login: "robot",
      });
      await db
        .update(connectionGrants)
        .set({ status: "revoked" })
        .where(eq(connectionGrants.id, dedicated.id));
      expect(await resolveGitHubOperationCredentials(db, input)).toMatchObject({
        status: "unavailable",
        source: "dedicated",
        env: {},
      });
      await db
        .update(connectionGrants)
        .set({ status: "active" })
        .where(eq(connectionGrants.id, dedicated.id));
      await db
        .update(toolConnections)
        .set({ enabled: false })
        .where(eq(toolConnections.id, dedicated.connectionId));
      expect(await resolveGitHubOperationCredentials(db, input)).toMatchObject({
        status: "unavailable",
        source: "dedicated",
        env: {},
      });
    });
    it("does not resolve the company default person's GitHub", async () => {
      const input = await seed();
      await grant(input, "A");
      await db
        .update(runIdentityContexts)
        .set({ cause: "company_default" })
        .where(eq(runIdentityContexts.runId, input.runId));
      expect((await resolveGitHubOperationCredentials(db, input)).env).toEqual(
        {},
      );
    });
    it.each([false, true])(
      "withholds sponsor and dedicated credentials from every low-trust policy source (dedicated=%s)",
      async (dedicated) => {
        for (const source of [
          "issue",
          "run",
          "agent",
          "project",
          "quarantined",
          "invalid",
          "missing_issue",
        ] as const) {
          const input = await seed();
          await grant(input, "A");
          if (dedicated) await grant(input, "robot", true);
          // Sponsor attribution is deliberately retained: it must not become a
          // credential grant just because the shared agent was dispatched for them.
          await db
            .update(issues)
            .set({
              originKind: "chat_channel",
              responsibleUserId: "A",
              createdByUserId: "A",
            })
            .where(eq(issues.id, input.issueId));
          const policy = {
            authorizationPolicy: {
              trustPreset: LOW_TRUST_REVIEW_PRESET,
              trustBoundary: {
                mode: LOW_TRUST_REVIEW_PRESET,
                companyId: input.companyId,
                rootIssueId: input.issueId,
                issueIds: [input.issueId],
                allowedAgentIds: [input.agentId],
                allowedToolClasses: ["git.read", "github.pr.read"],
              },
            },
          };
          if (source === "issue")
            await db
              .update(issues)
              .set({ executionPolicy: policy })
              .where(eq(issues.id, input.issueId));
          if (source === "run")
            await db
              .update(heartbeatRuns)
              .set({
                contextSnapshot: {
                  issueId: input.issueId,
                  executionPolicy: policy,
                },
              })
              .where(eq(heartbeatRuns.id, input.runId));
          if (source === "agent")
            await db
              .update(agents)
              .set({ permissions: policy })
              .where(eq(agents.id, input.agentId));
          if (source === "project") {
            const projectId = randomUUID();
            await db.insert(projects).values({
              id: projectId,
              companyId: input.companyId,
              name: "Restricted",
              executionWorkspacePolicy: policy,
            });
            await db
              .update(issues)
              .set({ projectId })
              .where(eq(issues.id, input.issueId));
          }
          if (source === "quarantined")
            await db
              .update(issues)
              .set({
                sourceTrust: {
                  preset: LOW_TRUST_REVIEW_PRESET,
                  disposition: "quarantined",
                  sourceIssueId: input.issueId,
                },
              })
              .where(eq(issues.id, input.issueId));
          if (source === "invalid")
            await db
              .update(heartbeatRuns)
              .set({
                contextSnapshot: {
                  issueId: input.issueId,
                  executionPolicy: {
                    authorizationPolicy: { trustPreset: "unknown" },
                  },
                },
              })
              .where(eq(heartbeatRuns.id, input.runId));
          if (source === "missing_issue")
            await db
              .update(heartbeatRuns)
              .set({ contextSnapshot: { issueId: randomUUID() } })
              .where(eq(heartbeatRuns.id, input.runId));
          vault.resolveSecretValue.mockClear();
          vault.resolveUserSecretValue.mockClear();
          expect(
            await resolveGitHubOperationCredentials(db, input),
            source,
          ).toMatchObject({
            status: "unavailable",
            env: {},
            reason: expect.stringContaining("low-trust"),
          });
          expect(vault.resolveSecretValue, source).not.toHaveBeenCalled();
          expect(vault.resolveUserSecretValue, source).not.toHaveBeenCalled();
          const [history] = await db
            .select()
            .from(runIdentityContexts)
            .where(eq(runIdentityContexts.runId, input.runId));
          expect(history.github, source).toMatchObject({
            status: "unavailable",
          });
          expect(JSON.stringify(history), source).not.toContain("test-token-");
        }
      },
    );
    it("rechecks a taskless run's current project policy before exporting credentials", async () => {
      const input = await seed();
      await grant(input, "A");
      const projectId = randomUUID();
      await db.insert(projects).values({
        id: projectId,
        companyId: input.companyId,
        name: "Taskless project",
      });
      await db
        .update(heartbeatRuns)
        .set({ contextSnapshot: { projectId } })
        .where(eq(heartbeatRuns.id, input.runId));
      expect(await resolveGitHubOperationCredentials(db, input)).toMatchObject({
        status: "available",
        login: "A",
      });
      await db
        .update(projects)
        .set({
          executionWorkspacePolicy: {
            authorizationPolicy: {
              trustPreset: LOW_TRUST_REVIEW_PRESET,
              trustBoundary: {
                mode: LOW_TRUST_REVIEW_PRESET,
                companyId: input.companyId,
                projectIds: [projectId],
                allowedAgentIds: [input.agentId],
              },
            },
          },
        })
        .where(eq(projects.id, projectId));
      vault.resolveSecretValue.mockClear();
      vault.resolveUserSecretValue.mockClear();
      expect(await resolveGitHubOperationCredentials(db, input)).toMatchObject({
        status: "unavailable",
        env: {},
      });
      expect(vault.resolveSecretValue).not.toHaveBeenCalled();
      expect(vault.resolveUserSecretValue).not.toHaveBeenCalled();
    });

    it("fails closed for missing or malformed bound task/project references", async () => {
      const input = await seed();
      await grant(input, "A");
      for (const contextSnapshot of [
        { projectId: randomUUID() },
        { projectId: "" },
        { projectId: false },
        { issueId: "" },
        { issueId: false },
      ]) {
        await db
          .update(heartbeatRuns)
          .set({ contextSnapshot })
          .where(eq(heartbeatRuns.id, input.runId));
        vault.resolveUserSecretValue.mockClear();
        if (Object.hasOwn(contextSnapshot, "issueId")) {
          await expect(
            resolveGitHubOperationCredentials(db, input),
          ).rejects.toMatchObject({
            status: 403,
            message: "Run task identity is invalid",
          });
        } else {
          expect(
            await resolveGitHubOperationCredentials(db, input),
          ).toMatchObject({ status: "unavailable", env: {} });
        }
        expect(vault.resolveUserSecretValue).not.toHaveBeenCalled();
      }
    });

    it("reuses a session broker across runs while rechecking live-run identity and revocation", async () => {
      const input = await seed();
      await grant(input, "A");
      await grant(input, "B");
      const broker = await createNativeGitHubAccess({
        scope: input, target: null, cwd: process.cwd(), env: { PATH: process.env.PATH },
        resolveCredentials: (binding) => resolveGitHubOperationCredentials(db, binding),
      });
      const post = () => fetch(`${broker.env.PAPERCLIP_GITHUB_BROKER_URL}/runtime-tools/github/credentials`, {
        method: "POST", headers: { authorization: `Bearer ${broker.env.PAPERCLIP_GITHUB_BRIDGE_TOKEN}` },
      });
      try {
        const releaseA = broker.activate(input);
        const a = await post();
        expect(a.status).toBe(200);
        expect((await a.json()).login).toBe("A");
        await db.update(heartbeatRuns).set({ status: "succeeded" }).where(eq(heartbeatRuns.id, input.runId));
        // Even a delayed controller release cannot authorize a finished DB run.
        expect((await post()).status).toBe(403);
        releaseA();
        const next = { ...input, runId: randomUUID() };
        await db.insert(heartbeatRuns).values({ id: next.runId, companyId: next.companyId, agentId: next.agentId, status: "running", contextSnapshot: { issueId: input.issueId } });
        await initializeRunIdentity(db, { companyId: input.companyId, runId: next.runId, responsibleUserId: "B", cause: "instruction" });
        broker.activate(next);
        const b = await post();
        expect(b.status).toBe(200);
        expect((await b.json()).login).toBe("B");
        await db.update(connectionGrants).set({ status: "revoked" }).where(eq(connectionGrants.companyId, input.companyId));
        const revoked = await post();
        expect((await revoked.json()).env).toEqual({});
      } finally { await broker.stop(); }
    });

    it("requires a run-scoped runtime capability and never accepts browser authentication or supplied identities", async () => {
      const input = await seed();
      await grant(input, "A");
      const app = express();
      app.use(express.json());
      app.use(runtimeConnectionIntentRoutes(db));
      app.use(errorHandler);
      const tokenInput = {
        ...input,
        responsibleUserId: "A",
        scope: "github_credentials" as const,
      };
      const token = createRuntimeToolsToken(tokenInput)!.token;
      const post = () => request(app).post("/runtime-tools/github/credentials");
      const a = await post()
        .set("Authorization", `Bearer ${token}`)
        .send({ responsibleUserId: "B" });
      expect(
        (
          await post()
            .set("Authorization", `Bearer ${token}`)
            .set("Sec-Fetch-Mode", "cors")
        ).status,
      ).toBe(200);
      expect(a.status).toBe(200);
      expect(a.body.login).toBe("A");
      expect(a.headers["cache-control"]).toBe("no-store");
      for (const [header, value] of [
        ["Origin", "http://127.0.0.1"],
        ["Cookie", "session=test"],
        ["Sec-Fetch-Site", "same-origin"],
      ]) {
        expect(
          (
            await post()
              .set("Authorization", `Bearer ${token}`)
              .set(header!, value!)
          ).status,
        ).toBe(403);
      }
      const wrongScope = createRuntimeToolsToken({
        ...tokenInput,
        scope: "connection_intents",
      })!.token;
      expect(
        (await post().set("Authorization", `Bearer ${wrongScope}`)).status,
      ).toBe(401);
      const wrongAgent = createRuntimeToolsToken({
        ...tokenInput,
        agentId: randomUUID(),
      })!.token;
      expect(
        (await post().set("Authorization", `Bearer ${wrongAgent}`)).status,
      ).toBe(403);
      // The runner bridge replaces Authorization, but forwards the separate run capability.
      expect(
        (
          await post()
            .set("Authorization", "Bearer bridge-host-token")
            .set("x-paperclip-github-capability", token)
        ).status,
      ).toBe(200);
      await switchTo(input, "B");
      const b = await post().set("Authorization", `Bearer ${token}`);
      expect(b.status).toBe(200);
      expect(b.body.env).toEqual({});
      await db
        .update(heartbeatRuns)
        .set({ status: "succeeded" })
        .where(eq(heartbeatRuns.id, input.runId));
      expect(
        (await post().set("Authorization", `Bearer ${token}`)).status,
      ).toBe(403);
    });
  },
);
