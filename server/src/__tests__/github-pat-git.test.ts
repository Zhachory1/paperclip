import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { and, eq } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { companySecretVersions, connectionGrants, createDb, secretAccessEvents, toolConnections } from "@paperclipai/db";
import { githubCredentialsFixture } from "./helpers/github-credentials-fixture.js";
import { getEmbeddedPostgresTestSupport, startEmbeddedPostgresTestDatabase } from "./helpers/embedded-postgres.js";
import { resolveGitHubOperationCredentials } from "../services/github-operation-credentials.js";
import { secretService } from "../services/secrets.js";

const support = await getEmbeddedPostgresTestSupport();
(support.supported ? describe : describe.skip)("GitHub PAT encrypted secret integration", () => {
  let database: Awaited<ReturnType<typeof startEmbeddedPostgresTestDatabase>>;
  let db: ReturnType<typeof createDb>;
  let directory: string;
  beforeAll(async () => {
    directory = mkdtempSync(path.join(os.tmpdir(), "paperclip-pat-test-"));
    vi.stubEnv("PAPERCLIP_SECRETS_MASTER_KEY_FILE", path.join(directory, "master.key"));
    database = await startEmbeddedPostgresTestDatabase("paperclip-pat-");
    db = createDb(database.connectionString);
  }, 30_000);
  afterAll(async () => {
    await db?.$client.end({ timeout: 1 });
    await database?.cleanup();
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
    if (directory) rmSync(directory, { recursive: true, force: true });
  }, 60_000);
  it("resolves the exact encrypted, versioned owner secret and audits its use", async () => {
    const fixture = githubCredentialsFixture(() => db);
    const input = await fixture.seed(), grant = await fixture.grant(input, "A");
    const secrets = secretService(db);
    const definition = await secrets.createUserSecretDefinition(input.companyId, {
      key: "pat_git_test", name: "PAT test", provider: "local_encrypted",
    });
    const secret = await secrets.createCurrentUserSecretValue(input.companyId, "A", {
      definitionId: definition.id, value: "synthetic-pat-v1",
    });
    await secrets.rotateCurrentUserSecretValue(input.companyId, "A", secret.id, { value: "synthetic-pat-v2" });
    await db.update(toolConnections).set({ authKind: "api_key", config: { sourceTemplateKey: "github", connectionMethodKey: "mcp-key",
      githubPatGitAccess: { enabled: true, grantId: grant.id } } }).where(eq(toolConnections.id, grant.connectionId));
    await db.update(connectionGrants).set({ providerTenant: null, credentialSecretRefs: [{
      secretId: secret.id, configPath: "credentials.authorization", versionSelector: 1,
    }] }).where(eq(connectionGrants.id, grant.id));
    const versions = await db.select().from(companySecretVersions).where(eq(companySecretVersions.secretId, secret.id));
    expect(JSON.stringify(versions)).not.toContain("synthetic-pat-v1");
    const fetchMock = vi.fn(async () => Response.json({ id: 123, login: "octocat" }));
    vi.stubGlobal("fetch", fetchMock);
    const result = await resolveGitHubOperationCredentials(db, input);
    expect(result).toMatchObject({ status: "available", grantId: grant.id, env: { GH_TOKEN: "synthetic-pat-v1" } });
    expect(fetchMock).toHaveBeenCalledWith("https://api.github.com/user", expect.objectContaining({
      headers: expect.objectContaining({ Authorization: "Bearer synthetic-pat-v1" }), redirect: "error", signal: expect.any(AbortSignal),
    }));
    const events = await db.select().from(secretAccessEvents).where(eq(secretAccessEvents.secretId, secret.id));
    expect(events.length).toBeGreaterThan(0);
    expect(JSON.stringify(events)).not.toContain("synthetic-pat-v1");
  });
  it.each(["latest-rotation", "disabled", "destroyed", "revoked"] as const)(
    "denies the already-resolved PAT when its version changes during /user: %s", async change => {
      const fixture = githubCredentialsFixture(() => db);
      const input = await fixture.seed(), grant = await fixture.grant(input, "A");
      const secrets = secretService(db);
      const definition = await secrets.createUserSecretDefinition(input.companyId, {
        key: "pat_version_test", name: "PAT version test", provider: "local_encrypted",
      });
      const secret = await secrets.createCurrentUserSecretValue(input.companyId, "A", {
        definitionId: definition.id, value: "synthetic-before-rotation",
      });
      await db.update(toolConnections).set({ authKind: "api_key", config: {
        sourceTemplateKey: "github", connectionMethodKey: "mcp-key",
        githubPatGitAccess: { enabled: true, grantId: grant.id },
      } }).where(eq(toolConnections.id, grant.connectionId));
      await db.update(connectionGrants).set({ providerTenant: null, credentialSecretRefs: [{
        secretId: secret.id, configPath: "credentials.authorization", versionSelector: change === "latest-rotation" ? "latest" : 1,
      }] }).where(eq(connectionGrants.id, grant.id));
      const fetchMock = vi.fn(async () => {
        if (change === "latest-rotation") {
          await secrets.rotateCurrentUserSecretValue(input.companyId, "A", secret.id, { value: "synthetic-narrower-pat" });
        } else {
          await db.update(companySecretVersions).set(change === "revoked" ? { revokedAt: new Date() } : { status: change })
            .where(and(eq(companySecretVersions.secretId, secret.id), eq(companySecretVersions.version, 1)));
        }
        return Response.json({ id: 123, login: "octocat" });
      });
      vi.stubGlobal("fetch", fetchMock);
      try {
        expect(await resolveGitHubOperationCredentials(db, input)).toMatchObject({ status: "unavailable", env: {} });
        expect(fetchMock).toHaveBeenCalledWith("https://api.github.com/user", expect.objectContaining({
          headers: expect.objectContaining({ Authorization: "Bearer synthetic-before-rotation" }),
        }));
      } finally { vi.unstubAllGlobals(); }
    },
  );
});
