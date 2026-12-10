/**
 * Generates examples/leaky/* from scripts/fixture-values.mjs.
 *
 * The fixtures must be format-exact — a detector tested against a token one
 * character short proves nothing — but committing credential-shaped literals to
 * a public repository is not acceptable either. So the values live as fragments
 * in fixture-values.mjs and are assembled here; the output directory is
 * gitignored. See examples/README.md for the reasoning.
 *
 * Run with `npm run fixtures`. `npm test` invokes it automatically.
 */
import fs from "node:fs";
import path from "node:path";
import { secrets as V, BANNER, pemFile, serviceAccountJson } from "./fixture-values.mjs";

const envDeploy = `${BANNER}
AWS_ACCESS_KEY_ID=${V.awsAccessKeyId}
AWS_SECRET_ACCESS_KEY="${V.awsSecretKey}"

GCP_API_KEY=${V.gcpApiKey}

GITHUB_TOKEN=${V.githubToken}
GITLAB_TOKEN=${V.gitlabToken}

SLACK_BOT_TOKEN=${V.slackBotToken}
SLACK_WEBHOOK_URL=${V.slackWebhook}
SLACK_APP_TOKEN=${V.slackAppLevel}

STRIPE_SECRET_KEY=${V.stripeKey}
TWILIO_ACCOUNT_SID=${V.twilioKey}
SENDGRID_API_KEY=${V.sendgridKey}
MAILGUN_API_KEY=${V.mailgunKey}

OPENAI_API_KEY=${V.openaiKey}
ANTHROPIC_API_KEY=${V.anthropicKey}
HUGGINGFACE_TOKEN=${V.huggingfaceKey}
DATABRICKS_TOKEN=${V.databricksKey}

SHOPIFY_TOKEN=${V.shopifyKey}
NPM_TOKEN=${V.npmToken}
PYPI_UPLOAD_TOKEN=${V.pypiToken}

GOOGLE_OAUTH_CLIENT_SECRET=${V.googleOauthSecret}
LINEAR_API_KEY=${V.linearKey}
NOTION_API_KEY=${V.notionKey}
MAPBOX_ACCESS_TOKEN=${V.mapboxKey}
`;

const configJs = `${BANNER.replace(/^/gm, "// ")}

export const integrations = {
  // Direct assignment of a live-shaped key.
  discordBotToken: "${V.discordToken}",
  discordAlertWebhook:
    "${V.discordWebhook}",
  telegram: "${V.telegramToken}",
  // The atlassian detector is deliberately same-line scoped, so the product
  // name has to sit on the same line as the token.
  atlassianJira: { apiToken: "${V.atlassianToken}", site: "https://fake-team.atlassian.net" },
};

// A signed session token pasted into source is still a secret to the scanner
// because the payload shape proves the format is real.
export const SESSION_ASSERTION = "${V.jwt}";

// Credentials embedded in a connection string are easy to miss in review.
export const DATABASE_URL = "${V.databaseUrl}";

export const REDIS_URL = "${V.redisUrl}";
`;

const deploySh = `#!/usr/bin/env bash
${BANNER}
set -euo pipefail

# A credential carried in a URL is the classic shell-script leak.
curl -fsS "${V.httpBasicUrl}" \\
  -H "Authorization: Bearer ${V.gitlabTokenAlt}"

# Webhook URL committed by someone who "just needed it to work once".
curl -X POST "${V.slackWebhookAlt}" \\
  -d '{"text":"deployed"}'

export ANOTHER_SECRET="${V.databricksKey}"
terraform init -input=false
terraform apply -auto-approve \\
  -var "stripe_key=${V.stripeKeyAlt}"
`;

const files = {
  ".env.deploy": envDeploy,
  "config.js": configJs,
  "deploy.sh": deploySh,
  "gcp-service-account.json": serviceAccountJson(),
  "deploy_key.pem": pemFile(),
};

const outDir = path.resolve("examples/leaky");
fs.mkdirSync(outDir, { recursive: true });
for (const [name, contents] of Object.entries(files)) {
  fs.writeFileSync(path.join(outDir, name), contents, "utf8");
}
console.log(
  `generated ${Object.keys(files).length} fixture files in examples/leaky/ ` +
    `(${Object.keys(V).length} synthetic credential shapes)`
);
