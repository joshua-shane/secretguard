/**
 * Messaging / commerce detectors: Discord, Telegram, Shopify.
 */
import type { Rule } from "../types.js";
import { isDiscordToken, isHex } from "../validators.js";

export const messagingRules: Rule[] = [
  {
    id: "discord-bot-token",
    title: "Discord bot token",
    severity: "high",
    confidence: "high",
    description:
      "A bot token is full control of the bot: it can DM servers' members, delete messages, and read every channel the bot was invited to.",
    remediation:
      "Reset the token in the Discord Developer Portal → Bot → Reset Token, and store it in an env var. Never put tokens in code examples.",
    referenceUrl: "https://discord.com/developers/docs/reference#authentication",
    pattern: /\b([MNO][A-Za-z\d_-]{23,25}\.eq[A-Za-z\d_-]{23}\.[A-Za-z\d_-]{27,38})\b/g,
    validate: ({ match }) => isDiscordToken(match),
  },
  {
    id: "discord-webhook-url",
    title: "Discord webhook URL",
    severity: "medium",
    confidence: "high",
    description:
      "discord.com/api/webhooks URLs post into a channel as the webhook — anyone who finds one can impersonate your bot/announcements.",
    remediation:
      "Delete and recreate the webhook in Server Settings → Integrations → Webhooks.",
    referenceUrl: "https://discord.com/developers/docs/resources/webhook",
    pattern:
      /https:\/\/(?:canary\.)?discord(?:app)?\.com\/api\/webhooks\/(\d{17,20})\/[A-Za-z0-9_-]{50,70}/g,
    validate: ({ groups }) => Boolean(groups && /^\d{17,20}$/.test(groups[1] ?? "")),
  },
  {
    id: "telegram-bot-token",
    title: "Telegram bot token",
    severity: "medium",
    confidence: "high",
    description:
      "bot API tokens (digits:hash) send messages as your bot and read updates — commonly abused for spam and scam campaigns.",
    remediation:
      "Revoke with @BotFather → /revoke, and keep the token in environment config.",
    referenceUrl: "https://core.telegram.org/bots/api",
    pattern: /\b(\d{8,10}:AA[A-Za-z0-9_-]{33})\b/g,
    validate: ({ match }) => match.length >= 44,
  },
  {
    id: "shopify-custom-app-token",
    title: "Shopify custom app token (shpat_)",
    severity: "high",
    confidence: "high",
    description:
      "shpat_ tokens read/write orders, customers and payment data on a live store — direct PCI and reputational exposure.",
    remediation:
      "Delete the app credentials in Shopify Admin → Apps, reinstall with least API scopes, and vault the token.",
    referenceUrl: "https://shopify.dev/docs/apps/build/authentication-authorization/access-tokens",
    pattern: /\b(shpat_[0-9a-fA-F]{32})\b/g,
    validate: ({ match }) => match.length === 38 && isHex(match.slice(6)),
  },
];
