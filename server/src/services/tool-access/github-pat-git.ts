type ConnectionConfig = { config: Record<string, unknown> };

export function isGitHubPatMethod(connection: ConnectionConfig): boolean {
  return connection.config.sourceTemplateKey === "github" && connection.config.connectionMethodKey === "mcp-key";
}

export function isGitHubPatConnection(connection: ConnectionConfig & { authKind: string; transport: string }): boolean {
  return isGitHubPatMethod(connection) && connection.authKind === "api_key" && connection.transport === "mcp_remote";
}

export function githubPatGitGrantId(config: Record<string, unknown>): string | null {
  const value = config.githubPatGitAccess;
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const consent = value as Record<string, unknown>;
  return consent.enabled === true && typeof consent.grantId === "string" && consent.grantId
    ? consent.grantId : null;
}

export async function verifyGitHubPatIdentity(token: string): Promise<{ userId: string; login: string } | null> {
  if (!token || /[\s\x00-\x1f\x7f]/.test(token)) return null;
  try {
    const response = await fetch("https://api.github.com/user", {
      headers: { Authorization: `Bearer ${token}`, Accept: "application/vnd.github+json" },
      redirect: "error",
      signal: AbortSignal.timeout(15_000),
    });
    if (!response.ok) return null;
    const user: unknown = await response.json();
    if (!user || typeof user !== "object") return null;
    const { id, login } = user as Record<string, unknown>;
    if (typeof id !== "number" || !Number.isSafeInteger(id) || id <= 0
      || typeof login !== "string" || !/^[a-z\d](?:[a-z\d-]{0,37}[a-z\d])?$/i.test(login)
      || login.includes("--")) return null;
    return { userId: String(id), login };
  } catch {
    return null;
  }
}
