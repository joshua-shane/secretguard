# Detector reference

Generated from the rule registry by `npm run docs:rules`. Do not edit by hand.

Tool version: `0.1.0` · detectors: **32**

| Severity | Count |
| --- | --- |
| critical | 6 |
| high | 15 |
| medium | 11 |

## Packs

### Cloud — 6 detectors

| Rule ID | Severity | Confidence | Detects | Reference |
| --- | --- | --- | --- | --- |
| `aws-access-key-id` | critical | high | AWS access key ID | [docs](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html) |
| `aws-secret-access-key` | critical | medium | AWS secret access key (paired with key ID) | [docs](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html) |
| `gcp-api-key` | high | high | Google API key | [docs](https://cloud.google.com/docs/authentication/api-keys) |
| `gcp-service-account-key` | critical | high | GCP service-account private key JSON | [docs](https://cloud.google.com/iam/docs/keys-create-delete) |
| `github-token` | critical | high | GitHub token | [docs](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github) |
| `gitlab-personal-token` | high | high | GitLab personal access token | [docs](https://docs.gitlab.com/ee/user/profile/personal_access_tokens.html) |

#### `aws-access-key-id` — AWS access key ID

**Severity:** critical · **Confidence:** high

An AWS access key ID identifies an IAM principal. Paired with its 40-char secret it grants direct API access; key IDs alone still map the account.

**Remediation:** Rotate the key in the AWS IAM console, delete it from history, and switch to short-lived credentials (IAM roles, STS, OIDC).

**Suppress:** add `secretguard:ignore aws-access-key-id <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

#### `aws-secret-access-key` — AWS secret access key (paired with key ID)

**Severity:** critical · **Confidence:** medium

A 40-char base64-alphabet string assigned to an AWS-shaped key name. This is the format of an AWS secret access key — the half of the credential pair that grants actual access.

**Remediation:** Rotate the key pair in IAM, then remove both values from source and history.

**Suppress:** add `secretguard:ignore aws-secret-access-key <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

#### `gcp-api-key` — Google API key

**Severity:** high · **Confidence:** high

Google API keys (AIza…) authenticate billable API calls. Unrestricted keys get abused for quota drain and Maps/Places billing fraud.

**Remediation:** Rotate in Google Cloud Console → APIs & Services → Credentials, and restrict the new key by API and IP/referrer.

**Suppress:** add `secretguard:ignore gcp-api-key <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

#### `gcp-service-account-key` — GCP service-account private key JSON

**Severity:** critical · **Confidence:** high

A service-account JSON contains a full RSA private key plus the client email — anyone with this file can mint OAuth tokens as your service account.

**Remediation:** Delete the key in IAM & Admin → Service Accounts, and use Workload Identity Federation or ADC from a secret manager instead.

**Suppress:** add `secretguard:ignore gcp-service-account-key <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

#### `github-token` — GitHub token

**Severity:** critical · **Confidence:** high

ghp_/gho_/ghu_/ghs_/ghr_/github_pat_ tokens grant repo, org, or user access. Classic tokens are full-access by default; one leak can rewrite your source of truth.

**Remediation:** Revoke at Settings → Developer settings → Tokens, prefer fine-grained tokens with least privilege, and store them in a secret manager or GH Actions secrets.

**Suppress:** add `secretguard:ignore github-token <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

#### `gitlab-personal-token` — GitLab personal access token

**Severity:** high · **Confidence:** high

glpat- tokens authenticate to GitLab APIs and git-over-HTTPS. Depending on scopes they read private repos, push code, or manage pipelines.

**Remediation:** Revoke under User settings → Access Tokens, move the value into CI variables, and scope new tokens narrowly.

**Suppress:** add `secretguard:ignore gitlab-personal-token <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

### Saas — 12 detectors

| Rule ID | Severity | Confidence | Detects | Reference |
| --- | --- | --- | --- | --- |
| `slack-token` | high | high | Slack token | [docs](https://api.slack.com/authentication/token-types) |
| `slack-webhook-url` | medium | high | Slack incoming webhook URL | [docs](https://api.slack.com/messaging/webhooks) |
| `slack-app-level-token` | high | high | Slack app-level token (xapp-) | [docs](https://api.slack.com/authentication/token-types) |
| `stripe-api-key` | critical | high | Stripe API key | [docs](https://docs.stripe.com/keys) |
| `twilio-api-key` | high | high | Twilio API key / account SID | [docs](https://www.twilio.com/docs/usage/api/keys) |
| `sendgrid-api-key` | high | high | SendGrid API key | [docs](https://www.twilio.com/docs/sendgrid/for-developers/writing-and-reading-responses-to-api-calls) |
| `mailgun-api-key` | high | high | Mailgun API key | [docs](https://documentation.mailgun.com/en/latest/api-intro.html) |
| `atlassian-token` | medium | medium | Atlassian (Jira/Confluence) token | [docs](https://support.atlassian.com/atlassian-account/docs/manage-api-tokens-for-your-atlassian-account/) |
| `linear-api-key` | medium | high | Linear API key | [docs](https://developers.linear.app/docs/graphql/working-with-the-api) |
| `notion-api-key` | medium | medium | Notion integration token | [docs](https://developers.notion.com/docs/getting-started) |
| `mapbox-token` | medium | high | Mapbox access token | [docs](https://docs.mapbox.com/help/troubleshooting/how-to-use-mapbox-securely/) |
| `google-oauth-client-secret` | medium | high | Google OAuth client secret | [docs](https://developers.google.com/identity/protocols/oauth2/web-server) |

#### `slack-token` — Slack token

**Severity:** high · **Confidence:** high

xoxb-/xoxp-/xoxa-/xoxr-/xoxs- tokens act as a Slack user or bot: they read messages, DM anyone in the workspace, and list channels.

**Remediation:** Revoke in Slack → Settings → Basic Information (or the app's OAuth page), audit bot scopes, and move the replacement into your secret store.

**Suppress:** add `secretguard:ignore slack-token <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

#### `slack-webhook-url` — Slack incoming webhook URL

**Severity:** medium · **Confidence:** high

hooks.slack.com webhook URLs let anyone post into your channel — a classic phishing and internal-recon channel.

**Remediation:** Delete and recreate the webhook in Slack app configuration; keep the URL server-side.

**Suppress:** add `secretguard:ignore slack-webhook-url <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

#### `slack-app-level-token` — Slack app-level token (xapp-)

**Severity:** high · **Confidence:** high

xapp- tokens authorize the app itself (Socket Mode, event subscriptions) across every workspace that installed it.

**Remediation:** Rotate under Basic Information → App-Level Tokens and scope to minimum installs.

**Suppress:** add `secretguard:ignore slack-app-level-token <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

#### `stripe-api-key` — Stripe API key

**Severity:** critical · **Confidence:** high

sk_live/rk_live keys are full or restricted access to your Stripe account: charges, refunds, payouts, customer PII. sk_test still leaks integration logic; pk_live is publishable but should not be in server code.

**Remediation:** Roll the key in Dashboard → Developers → API keys, put it in a secret manager, and never ship sk_ keys to browsers.

**Suppress:** add `secretguard:ignore stripe-api-key <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

#### `twilio-api-key` — Twilio API key / account SID

**Severity:** high · **Confidence:** high

AC (account SID) + SK (api key) pairs send SMS/voice as you and read message logs — also a toll-fraud vector.

**Remediation:** Rotate in Twilio Console → Account → API Keys, and reference keys via environment variables only.

**Suppress:** add `secretguard:ignore twilio-api-key <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

#### `sendgrid-api-key` — SendGrid API key

**Severity:** high · **Confidence:** high

SG.-keys can send mail as your domain and read recipient lists — used for phishing at scale and unsubscribes.

**Remediation:** Delete the key in SendGrid Settings → API Keys, use scoped subuser keys, and store them in your secret manager.

**Suppress:** add `secretguard:ignore sendgrid-api-key <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

#### `mailgun-api-key` — Mailgun API key

**Severity:** high · **Confidence:** high

key-… Mailgun tokens send and read your outbound mail — domain reputation damage is immediate when abused.

**Remediation:** Rotate in Mailgun → Settings → API Keys, and restrict sending domains per key.

**Suppress:** add `secretguard:ignore mailgun-api-key <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

#### `atlassian-token` — Atlassian (Jira/Confluence) token

**Severity:** medium · **Confidence:** medium

Atlassian API tokens and app secrets authenticate to Jira/Confluence APIs with the owner's permissions — read tickets, edit wikis, list users.

**Remediation:** Revoke at id.atlassian.com → Security → API tokens, and use OAuth app grants for automation.

**Suppress:** add `secretguard:ignore atlassian-token <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

#### `linear-api-key` — Linear API key

**Severity:** medium · **Confidence:** high

li_api_ keys read and write your entire Linear workspace: issues, customers, roadmap notes.

**Remediation:** Rotate in Linear → Settings → API, and use per-service keys with read-only scopes where possible.

**Suppress:** add `secretguard:ignore linear-api-key <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

#### `notion-api-key` — Notion integration token

**Severity:** medium · **Confidence:** medium

Notion integration tokens (secret_/ntn_) expose every page/workspace the integration was shared with — often docs, CRM notes, plans.

**Remediation:** Rotate in Notion → Settings → Connections, and share only the databases each integration needs.

**Suppress:** add `secretguard:ignore notion-api-key <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

#### `mapbox-token` — Mapbox access token

**Severity:** medium · **Confidence:** high

pk./sk. Mapbox tokens bill your account for every abused geocode/route request; sk. tokens also modify account resources.

**Remediation:** Roll the token in Mapbox Accounts → Access Tokens, and lock down the secret token server-side. Add URL restrictions to public tokens.

**Suppress:** add `secretguard:ignore mapbox-token <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

#### `google-oauth-client-secret` — Google OAuth client secret

**Severity:** medium · **Confidence:** high

GOCSPX-… client secrets belong to OAuth web clients. On their own they are semi-public, but combined with a client id they enable token theft flows against your consent screen and can rotate refresh tokens.

**Remediation:** Rotate in Google Cloud → APIs & Services → Credentials; keep secrets server-side only. Client secrets for installed/native apps should never be treated as confidential.

**Suppress:** add `secretguard:ignore google-oauth-client-secret <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

### Ai — 4 detectors

| Rule ID | Severity | Confidence | Detects | Reference |
| --- | --- | --- | --- | --- |
| `openai-api-key` | high | high | OpenAI API key | [docs](https://platform.openai.com/docs/api-reference/api-keys) |
| `anthropic-api-key` | high | high | Anthropic API key | [docs](https://docs.anthropic.com/en/api/authentication) |
| `huggingface-token` | medium | high | Hugging Face access token | [docs](https://huggingface.co/docs/hub/security-tokens) |
| `databricks-token` | high | high | Databricks personal access token | [docs](https://docs.databricks.com/en/dev-tools/auth/pat.html) |

#### `openai-api-key` — OpenAI API key

**Severity:** high · **Confidence:** high

sk-/sk-proj- keys spend your organization's money directly and can read fine-tuned models and assistant data.

**Remediation:** Revoke in platform.openai.com → API keys, create a project-scoped key with limits, and load it from the environment.

**Suppress:** add `secretguard:ignore openai-api-key <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

#### `anthropic-api-key` — Anthropic API key

**Severity:** high · **Confidence:** high

sk-ant- keys bill your Anthropic console account and access Claude models and message history under org permissions.

**Remediation:** Rotate at console.anthropic.com → Settings → API Keys, and keep keys server-side only.

**Suppress:** add `secretguard:ignore anthropic-api-key <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

#### `huggingface-token` — Hugging Face access token

**Severity:** medium · **Confidence:** high

hf_ tokens write to private models/datasets and read gated resources; abuse poisons supply chains via model uploads.

**Remediation:** Revoke at huggingface.co → Settings → Access Tokens; use scoped, read-only tokens for CI.

**Suppress:** add `secretguard:ignore huggingface-token <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

#### `databricks-token` — Databricks personal access token

**Severity:** high · **Confidence:** high

dapi- tokens run notebooks, jobs and cluster commands that read your lakehouse data — effectively remote code execution on your warehouse.

**Remediation:** Revoke in the Databricks workspace → User settings → Developer, and use OAuth/M2M tokens with scoped permissions.

**Suppress:** add `secretguard:ignore databricks-token <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

### Messaging — 4 detectors

| Rule ID | Severity | Confidence | Detects | Reference |
| --- | --- | --- | --- | --- |
| `discord-bot-token` | high | high | Discord bot token | [docs](https://discord.com/developers/docs/reference#authentication) |
| `discord-webhook-url` | medium | high | Discord webhook URL | [docs](https://discord.com/developers/docs/resources/webhook) |
| `telegram-bot-token` | medium | high | Telegram bot token | [docs](https://core.telegram.org/bots/api) |
| `shopify-custom-app-token` | high | high | Shopify custom app token (shpat_) | [docs](https://shopify.dev/docs/apps/build/authentication-authorization/access-tokens) |

#### `discord-bot-token` — Discord bot token

**Severity:** high · **Confidence:** high

A bot token is full control of the bot: it can DM servers' members, delete messages, and read every channel the bot was invited to.

**Remediation:** Reset the token in the Discord Developer Portal → Bot → Reset Token, and store it in an env var. Never put tokens in code examples.

**Suppress:** add `secretguard:ignore discord-bot-token <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

#### `discord-webhook-url` — Discord webhook URL

**Severity:** medium · **Confidence:** high

discord.com/api/webhooks URLs post into a channel as the webhook — anyone who finds one can impersonate your bot/announcements.

**Remediation:** Delete and recreate the webhook in Server Settings → Integrations → Webhooks.

**Suppress:** add `secretguard:ignore discord-webhook-url <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

#### `telegram-bot-token` — Telegram bot token

**Severity:** medium · **Confidence:** high

bot API tokens (digits:hash) send messages as your bot and read updates — commonly abused for spam and scam campaigns.

**Remediation:** Revoke with @BotFather → /revoke, and keep the token in environment config.

**Suppress:** add `secretguard:ignore telegram-bot-token <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

#### `shopify-custom-app-token` — Shopify custom app token (shpat_)

**Severity:** high · **Confidence:** high

shpat_ tokens read/write orders, customers and payment data on a live store — direct PCI and reputational exposure.

**Remediation:** Delete the app credentials in Shopify Admin → Apps, reinstall with least API scopes, and vault the token.

**Suppress:** add `secretguard:ignore shopify-custom-app-token <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

### Packages — 2 detectors

| Rule ID | Severity | Confidence | Detects | Reference |
| --- | --- | --- | --- | --- |
| `npm-token` | high | high | npm access token | [docs](https://docs.npmjs.com/about-access-tokens) |
| `pypi-upload-token` | high | high | PyPI upload token | [docs](https://docs.pypi.org/api/token/) |

#### `npm-token` — npm access token

**Severity:** high · **Confidence:** high

npm tokens (npm_ / legacy _npm) publish packages under your name — the standard entry point for dependency-hijack malware campaigns.

**Remediation:** Revoke at npmjs.com → Access Tokens, use granular automation tokens scoped to single packages, and never store .npmrc auth lines in git.

**Suppress:** add `secretguard:ignore npm-token <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

#### `pypi-upload-token` — PyPI upload token

**Severity:** high · **Confidence:** high

pypi-AgEIcHlwaS5vcmc… tokens publish wheels to PyPI under your project — one leaked token becomes a supply-chain incident for every downstream install.

**Remediation:** Revoke on pypi.org → Account settings → API tokens, prefer Trusted Publishing (OIDC) from CI, and scope tokens per project.

**Suppress:** add `secretguard:ignore pypi-upload-token <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

### Formats — 3 detectors

| Rule ID | Severity | Confidence | Detects | Reference |
| --- | --- | --- | --- | --- |
| `private-key-pem` | critical | high | Private key (PEM block) | [docs](https://datatracker.ietf.org/doc/html/rfc7468) |
| `jwt-token` | medium | medium | JSON Web Token | [docs](https://datatracker.ietf.org/doc/html/rfc7519) |
| `url-with-credentials` | high | high | URL embedding username:password | [docs](https://datatracker.ietf.org/doc/html/rfc3986#section-3.2.1) |

#### `private-key-pem` — Private key (PEM block)

**Severity:** critical · **Confidence:** high

A BEGIN…PRIVATE KEY block is raw cryptographic key material (TLS, SSH, signing, PGP). Whoever has it is you.

**Remediation:** Treat the key as compromised: revoke/reissue the certificate or credential, regenerate the keypair, move storage to a KMS/secret manager, and purge the file from git history.

**Suppress:** add `secretguard:ignore private-key-pem <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

#### `jwt-token` — JSON Web Token

**Severity:** medium · **Confidence:** medium

A structurally valid JWT (header.payload.signature) with a real signature segment. Signed session JWTs are bearer credentials; even expired ones leak PII from their payload and reveal signing algorithms.

**Remediation:** Remove from source, and if long-lived, rotate the signing key and revoke sessions. Use short-lived access tokens kept in memory/HttpOnly cookies.

**Suppress:** add `secretguard:ignore jwt-token <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

#### `url-with-credentials` — URL embedding username:password

**Severity:** high · **Confidence:** high

scheme://user:password@host URLs put the password in plaintext everywhere the URL is logged, copied, or shown in process listings (databases, Redis, AMQP, git remotes).

**Remediation:** Move credentials into environment variables or a secret store; for git remotes use a credential manager instead of an in-URL password.

**Suppress:** add `secretguard:ignore url-with-credentials <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

### Generic — 1 detectors

| Rule ID | Severity | Confidence | Detects | Reference |
| --- | --- | --- | --- | --- |
| `high-entropy-assignment` | medium | low | High-entropy value assigned to a secret-like name | [docs](https://github.com/joshua-shane/secretguard#entropy-rule) |

#### `high-entropy-assignment` — High-entropy value assigned to a secret-like name

**Severity:** medium · **Confidence:** low

A variable named like a credential (token/secret/api key/password/…) holds a high-entropy string. No known vendor prefix matched, so this is heuristic — verify manually.

**Remediation:** If real: move to your secret manager and rotate. If fake: add `secretguard:ignore high-entropy-assignment <reason>` or baseline it.

**Suppress:** add `secretguard:ignore high-entropy-assignment <reason>` on the line,
or run `secretguard baseline` to accept it for the whole repository.

