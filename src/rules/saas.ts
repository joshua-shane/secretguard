/**
 * SaaS detectors: Slack, Stripe, Twilio, SendGrid, Mailgun, Atlassian,
 * Linear, Notion, Mapbox, Google OAuth client secret.
 */
import type { Rule } from "../types.js";
import {
  isValidSlackToken,
  isValidStripeKey,
  isValidTwilioKey,
  isHex,
} from "../validators.js";

export const saasRules: Rule[] = [
  {
    id: "slack-token",
    title: "Slack token",
    severity: "high",
    confidence: "high",
    description:
      "xoxb-/xoxp-/xoxa-/xoxr-/xoxs- tokens act as a Slack user or bot: they read messages, DM anyone in the workspace, and list channels.",
    remediation:
      "Revoke in Slack → Settings → Basic Information (or the app's OAuth page), audit bot scopes, and move the replacement into your secret store.",
    referenceUrl: "https://api.slack.com/authentication/token-types",
    pattern: /\b(xox[baprs]-[0-9a-zA-Z-]{10,})\b/g,
    validate: ({ match }) => isValidSlackToken(match),
  },
  {
    id: "slack-webhook-url",
    title: "Slack incoming webhook URL",
    severity: "medium",
    confidence: "high",
    description:
      "hooks.slack.com webhook URLs let anyone post into your channel — a classic phishing and internal-recon channel.",
    remediation:
      "Delete and recreate the webhook in Slack app configuration; keep the URL server-side.",
    referenceUrl: "https://api.slack.com/messaging/webhooks",
    pattern:
      /https:\/\/hooks\.slack\.com\/services\/T[0-9A-Z]{8,11}\/B[0-9A-Z]{8,11}\/[0-9A-Za-z]{20,40}/g,
  },
  {
    id: "slack-app-level-token",
    title: "Slack app-level token (xapp-)",
    severity: "high",
    confidence: "high",
    description:
      "xapp- tokens authorize the app itself (Socket Mode, event subscriptions) across every workspace that installed it.",
    remediation: "Rotate under Basic Information → App-Level Tokens and scope to minimum installs.",
    referenceUrl: "https://api.slack.com/authentication/token-types",
    pattern: /\b(xapp-[0-9A-Za-z_-]{40,60})\b/g,
    validate: ({ match }) => {
      const rest = match.slice(5);
      return rest.split("-").length >= 3 && isHex(rest.replace(/-/g, "").slice(0, 8));
    },
  },
  {
    id: "stripe-api-key",
    title: "Stripe API key",
    severity: "critical",
    confidence: "high",
    description:
      "sk_live/rk_live keys are full or restricted access to your Stripe account: charges, refunds, payouts, customer PII. sk_test still leaks integration logic; pk_live is publishable but should not be in server code.",
    remediation:
      "Roll the key in Dashboard → Developers → API keys, put it in a secret manager, and never ship sk_ keys to browsers.",
    referenceUrl: "https://docs.stripe.com/keys",
    pattern: /\b((?:sk|rk|pk)_(?:live|test)_[0-9a-zA-Z]{24,99})\b/g,
    validate: ({ match }) => isValidStripeKey(match),
  },
  {
    id: "twilio-api-key",
    title: "Twilio API key / account SID",
    severity: "high",
    confidence: "high",
    description:
      "AC (account SID) + SK (api key) pairs send SMS/voice as you and read message logs — also a toll-fraud vector.",
    remediation:
      "Rotate in Twilio Console → Account → API Keys, and reference keys via environment variables only.",
    referenceUrl: "https://www.twilio.com/docs/usage/api/keys",
    pattern: /\b((?:AC|SK)[0-9a-fA-F]{32})\b/g,
    validate: ({ match }) => isValidTwilioKey(match),
  },
  {
    id: "sendgrid-api-key",
    title: "SendGrid API key",
    severity: "high",
    confidence: "high",
    description:
      "SG.-keys can send mail as your domain and read recipient lists — used for phishing at scale and unsubscribes.",
    remediation:
      "Delete the key in SendGrid Settings → API Keys, use scoped subuser keys, and store them in your secret manager.",
    referenceUrl: "https://www.twilio.com/docs/sendgrid/for-developers/writing-and-reading-responses-to-api-calls",
    pattern: /\b(SG\.[A-Za-z0-9_-]{20,100}\.[A-Za-z0-9_-]{30,80})\b/g,
    validate: ({ match }) => {
      const parts = match.slice(3).split(".");
      return parts.length === 2 && parts[0].length >= 20 && parts[1].length >= 30;
    },
  },
  {
    id: "mailgun-api-key",
    title: "Mailgun API key",
    severity: "high",
    confidence: "high",
    description:
      "key-… Mailgun tokens send and read your outbound mail — domain reputation damage is immediate when abused.",
    remediation:
      "Rotate in Mailgun → Settings → API Keys, and restrict sending domains per key.",
    referenceUrl: "https://documentation.mailgun.com/en/latest/api-intro.html",
    pattern: /\b(key-[0-9a-zA-Z]{32,40})\b/g,
    validate: ({ match }) => match.length >= 36 && match.length <= 44,
  },
  {
    id: "atlassian-token",
    title: "Atlassian (Jira/Confluence) token",
    severity: "medium",
    confidence: "medium",
    description:
      "Atlassian API tokens and app secrets authenticate to Jira/Confluence APIs with the owner's permissions — read tickets, edit wikis, list users.",
    remediation:
      "Revoke at id.atlassian.com → Security → API tokens, and use OAuth app grants for automation.",
    referenceUrl: "https://support.atlassian.com/atlassian-account/docs/manage-api-tokens-for-your-atlassian-account/",
    pattern:
      /(?:atlassian|jira|confluence).{0,30}?\b([0-9a-fA-F]{24}|RDT[A-Za-z0-9]{32})\b/gi,
    validate: ({ match }) => {
      const m = /\b([0-9a-fA-F]{24}|RDT[A-Za-z0-9]{32})\b/.exec(match);
      if (!m) return false;
      const v = m[1];
      return v.startsWith("RDT") ? v.length === 35 : isHex(v);
    },
  },
  {
    id: "linear-api-key",
    title: "Linear API key",
    severity: "medium",
    confidence: "high",
    description:
      "li_api_ keys read and write your entire Linear workspace: issues, customers, roadmap notes.",
    remediation:
      "Rotate in Linear → Settings → API, and use per-service keys with read-only scopes where possible.",
    referenceUrl: "https://developers.linear.app/docs/graphql/working-with-the-api",
    pattern: /\b(li_api_[A-Za-z0-9]{32})\b/g,
    validate: ({ match }) => match.length === 39,
  },
  {
    id: "notion-api-key",
    title: "Notion integration token",
    severity: "medium",
    confidence: "medium",
    description:
      "Notion integration tokens (secret_/ntn_) expose every page/workspace the integration was shared with — often docs, CRM notes, plans.",
    remediation:
      "Rotate in Notion → Settings → Connections, and share only the databases each integration needs.",
    referenceUrl: "https://developers.notion.com/docs/getting-started",
    pattern: /\b((?:secret|ntn)_[A-Za-z0-9_-]{22,64})\b/g,
    validate: ({ match }) => match.length >= 28,
  },
  {
    id: "mapbox-token",
    title: "Mapbox access token",
    severity: "medium",
    confidence: "high",
    description:
      "pk./sk. Mapbox tokens bill your account for every abused geocode/route request; sk. tokens also modify account resources.",
    remediation:
      "Roll the token in Mapbox Accounts → Access Tokens, and lock down the secret token server-side. Add URL restrictions to public tokens.",
    referenceUrl: "https://docs.mapbox.com/help/troubleshooting/how-to-use-mapbox-securely/",
    pattern: /\b([psk]k\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{10,}|\bsk\.eyJ[A-Za-z0-9_.-]{40,})\b/g,
    validate: ({ match }) => {
      if (match.startsWith("sk.eyJ")) return match.length >= 60;
      const parts = match.split(".");
      return parts.length === 3 && parts[1].length >= 20 && parts[2].length >= 10;
    },
  },
  {
    id: "google-oauth-client-secret",
    title: "Google OAuth client secret",
    severity: "medium",
    confidence: "high",
    description:
      "GOCSPX-… client secrets belong to OAuth web clients. On their own they are semi-public, but combined with a client id they enable token theft flows against your consent screen and can rotate refresh tokens.",
    remediation:
      "Rotate in Google Cloud → APIs & Services → Credentials; keep secrets server-side only. Client secrets for installed/native apps should never be treated as confidential.",
    referenceUrl: "https://developers.google.com/identity/protocols/oauth2/web-server",
    pattern: /\b(GOCSPX-[0-9A-Za-z_-]{28})\b/g,
    validate: ({ match }) => match.length === 35,
  },
];
