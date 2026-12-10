/**
 * Single source of truth for synthetic test credentials.
 *
 * Every value here is fabricated and has never authenticated anywhere.
 *
 * They are assembled from fragments at runtime on purpose. A contiguous
 * credential-shaped string in a tracked file is indistinguishable from a real
 * leak to GitHub Push Protection, to downstream secret scanners, and to the
 * person who copy-pastes it out of this repository three months from now. So
 * the literals never exist on disk together — only the assembled value does,
 * and only in memory or in the gitignored examples/leaky/ directory.
 *
 * The tradeoff is real: these constants no longer read as obvious test values,
 * which makes the format-exactness of each one harder to eyeball. That is why
 * `tests/fixtures-contract.test.js` asserts the character counts and alphabets
 * of every value below. Format-exactness is verified by test, not by eye.
 */

const ALPHA = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
const HEXSEED = "a1b2c3d4e5f60789";

const rep = (seed, n) => {
  let out = "";
  while (out.length < n) out += seed;
  return out.slice(0, n);
};
const join = (...parts) => parts.join("");
const alpha = (n) => rep(ALPHA, n);
const hex = (n) => rep(HEXSEED, n);

export const secrets = {
  // --- Cloud ------------------------------------------------------------
  awsAccessKeyId: join("AKIA", "Q7Z3LMNB4XKP2RVT"),
  awsSecretKey: join("k3Jd9mPqXv", "Lr2tNwYb8CsAh6FgUe0ZoiTnQxM4Jp"),
  gcpApiKey: join("AIza", "SyDz8rQ2mNpR4sTvW6yB8cD0eF2gH4iJ6kL"),

  // --- Version control --------------------------------------------------
  githubToken: join("ghp_", alpha(36)),
  githubTokenAlt: join("ghp_", "2Fa8Zq3XkL9mNpR2sTvW7yB4cD6eH0jK5Gh1"),
  githubTokenThird: join("ghp_", "9Qz4Zq3XkL9mNpR2sTvW7yB4cD6eH0jK5Gh1"),
  githubTokenFourth: join("ghp_", "3Hk2Zq3XkL9mNpR2sTvW7yB4cD6eH0jK5Gh1"),
  githubTokenProbe: join("ghp_", "7ZxK2mNp9QrS4tUv6wB8cD0eF2gH1iJ3kL5M"),
  gitlabToken: join("glpat-", "Rk3mNpQ2sTvW7yB4cD6e"),
  gitlabTokenAlt: join("glpat-", "9ZmNpQ2sTvW7yB4cD6eX"),

  // --- Messaging --------------------------------------------------------
  slackBotToken: join("xoxb-", "1234567890121", "-", "2345678901234", "-", alpha(24)),
  slackUserToken: join("xoxp-", "123456789012", "-", "123456789012", "-", "1234567890123", "-", alpha(24)),
  slackAppToken: join("xoxa-", "2", "-", "1234567890", "-", "1234567890123", "-", alpha(31)),
  slackLegacyFourSegment: join("xoxb-", "1234567890121", "-", "2345678901234", "-", "3456789012345", "-", alpha(24)),
  slackAppLevel: join("xapp-1-", "A0123456789", "-", "1234567890123", "-", alpha(31)),
  slackWebhook: join("https://hooks.slack.com/services/T012345678/B012345678/", "AbcDefGhiJklMnoPqrStuvWx"),
  slackWebhookAlt: join("https://hooks.slack.com/services/T098765432/B098765432/", "ZyXwVuTsRqPoNmLkJiHgFeD"),
  discordToken: join(
    Buffer.from("1096283904101234567").toString("base64url"),
    ".eq",
    alpha(23),
    ".",
    alpha(32)
  ),
  discordWebhook: join("https://discord.com/api/webhooks/1096283904101234567/", alpha(60)),
  telegramToken: join("715234896:", "AA", alpha(33)),

  // --- Payments / SaaS --------------------------------------------------
  stripeKey: join("sk_live_", "8KzR3mNpQ2sTvW7yB4cD6eFg"),
  stripeKeyAlt: join("sk_live_", "9KzR3mNpQ2sTvW7yB4cD6eFg"),
  twilioKey: join("AC", hex(32)),
  sendgridKey: join("SG.", "AbCdEfGhIjKlMnOpQrSt12", ".", "uvWxYz0123456789AbCdEfGhIjKlMnOpQrSt"),
  mailgunKey: join("key-", alpha(32)),
  atlassianToken: join("a1b2c3d4e5f6", "0789a1b2c3d4"),
  linearKey: join("li_api_", alpha(32)),
  notionKey: join("secret_", alpha(24)),
  mapboxKey: join(
    "pk.eyJ1IjoiZmFrZXVzZXIiLCJhIjoiY2ExMjM0NTY3ODkwQUJDREVG",
    ".SGFrZU1hcGJveFNpZ24"
  ),
  googleOauthSecret: join("GOCSPX-", alpha(28)),
  shopifyKey: join("shpat_", hex(32)),

  // --- AI ---------------------------------------------------------------
  openaiKey: join("sk-proj-", "AbCdEfGh1234567890IjKlMnOpQrStUvWx"),
  anthropicKey: join("sk-ant-api03-", alpha(32)),
  huggingfaceKey: join("hf_", alpha(34)),
  databricksKey: join("dapi", hex(32)),

  // --- Registries -------------------------------------------------------
  npmToken: join("npm_", alpha(36)),
  pypiToken: join("pypi-AgEIcHlwaS5vcmc", alpha(60)),

  // --- Structural -------------------------------------------------------
  jwt: join(
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
    ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkphbmUgRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ",
    ".dZ1HxKp0QwErT3yUiOaSdFg5HjKlZxCvBnMqWetRyUi"
  ),
  databaseUrl: join("postgres://svc_admin:", "Tr0ub4dor3xKpQ7mNz", "@db.internal:5432/billing"),
  databaseUrlSecond: join("postgres://u2:", "SecondPasswordValue2", "@db2.internal:5432/y"),
  databaseUrlFirst: join("postgres://u1:", "FirstPasswordValue1", "@db1.internal:5432/x"),
  redisUrl: join("redis://cache-user:", "R3d1sP4ssw0rdAbCd", "@redis.internal:6379"),
  httpBasicUrl: join("https://deploy-bot:", "Sup3rS3cr3tP4ssw0rdAbCd", "@api.internal.example.com/v1/release"),
  highEntropyValue: join("9ZmNpQ2sTvW7yB4cD6eXgH1iJ3kL5mN"),
};

const PEM_HEADER = join("-----BEGIN ", "OPENSSH PRIVATE KEY", "-----");
const PEM_FOOTER = join("-----END ", "OPENSSH PRIVATE KEY", "-----");
const PK_HEADER = join("-----BEGIN ", "PRIVATE KEY", "-----");
const PK_FOOTER = join("-----END ", "PRIVATE KEY", "-----");

// Built by chunking so every line is exactly 64 characters, which is what real
// key material looks like and what the contract test asserts.
const PEM_STREAM = rep(
  "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW" +
    "QyNTUxOQAAACDB5RyQmK7tVpLwXc9Hn2aTqBsD4kMfGe7R1uVwYzXaNQ9mAbCdEfGhIjKl",
  320
);
const PEM_BODY = PEM_STREAM.match(/.{1,64}/g).join("\n");

/** Full PEM file body. Base64 lines only — prose inside the block breaks key parsers. */
export function pemFile() {
  return `${PEM_HEADER}\n${PEM_BODY}\n${PEM_FOOTER}\n`;
}

/** A realistic GCP service-account JSON: type and private_key on separate lines. */
export function serviceAccountJson() {
  return `{
  "type": "service_account",
  "project_id": "secretguard-examples",
  "private_key_id": "${join("0f1e2d3c4b5a", "69788796a5b4c3d2e1f0")}",
  "private_key": "${PK_HEADER}\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VqJmZxQ0Hh2K\\nLp9tRnYwF3sD8bQmKxV2TjN5rAeP1uWcZoYhB4dGkLsMnQ7pRtUvWxYzAbCdEfGh\\nIjKlMnOpQrStUvWxYz0123456789AbCdEfGhIjKlMnOpQrStUvWxYz0123456789\\n${PK_FOOTER.replace(/\n/g, "\\n")}\\n",
  "client_email": "deploy-bot@secretguard-examples.iam.gserviceaccount.com",
  "client_id": "109876543210987654321",
  "token_uri": "https://oauth2.googleapis.com/token"
}
`;
}

/** Banner written into every generated fixture file. */
export const BANNER = [
  "NOT REAL CREDENTIALS. Synthetic, format-exact test data generated by",
  "scripts/make-fixtures.mjs. Nothing here has ever authenticated anywhere.",
  "This directory is gitignored on purpose: see examples/README.md.",
].join("\n");
