/**
 * This file is intentionally clean: it is realistic application code that a
 * naive secret scanner flags and secretguard must NOT flag.
 *
 * Every credential here is read from the environment at runtime, and the
 * inline notes use obvious placeholders rather than format-exact values.
 */

interface StorageConfig {
  connectionString: string;
  maxRetries: number;
}

export function storageConfigFromEnv(env = process.env): StorageConfig {
  const connectionString = env["AZURE_STORAGE_CONNECTION_STRING"];
  if (!connectionString) {
    throw new Error("AZURE_STORAGE_CONNECTION_STRING is required");
  }
  return { connectionString, maxRetries: Number(env["STORAGE_RETRIES"] ?? 3) };
}

export function stripeClientKey(env = process.env): string {
  // Injected by the platform; never a literal in source control.
  const key = env["STRIPE_SECRET_KEY"];
  if (!key) throw new Error("STRIPE_SECRET_KEY is not set");
  return key;
}

/**
 * Rotating a leaked key looks like this in docs. Note the placeholder shapes:
 * access key id is written as "AKIA...your-key-id", the secret as
 * "<your-secret-access-key>", and a token example as "ghp_<your-token>".
 * Placeholder detection is what keeps documentation from lighting up a scan.
 */
export function rotationGuide(): string {
  return [
    "1. Set AWS_ACCESS_KEY_ID to <your-access-key-id> in your shell profile.",
    "2. Set AWS_SECRET_ACCESS_KEY to <your-secret-access-key> via the vault.",
    "3. Export GITHUB_TOKEN=changeme locally until SSO is configured.",
  ].join("\n");
}

// Non-secret identifiers that share the shape space of real credentials.
export const TRACE_ID = "a3f8c2d1-6b7e-49a0-8d12-5fc6e7b80912";
export const BUILD_HASH = "8f14e45fceea167a5a36dedd4bea2543";
export const PUBLIC_CDN = "https://cdn.example.com/assets/app.4f8a2b1c.js";
export const DEMO_UUID = "3f2504e0-4d88-49d9-6509-664466446666";

// Long alphanumeric strings that are not credentials.
export const SIGNED_ASSET =
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
export const LOCALE_BLOB = "en-US|en-GB|fr-FR|de-DE|es-ES|ja-JP|ko-KR|pt-BR";
