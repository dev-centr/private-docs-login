import { ASSET_URLS } from "./assets.mjs"

export const CONTRACT_DOC_URL = "https://docs.devcentr.org/tools/private-docs-login/how-to/"
export const SUPPORT_EMAIL = "support@devcentr.org"
export const APP_PAGE_URL = "https://github.com/apps/private-docs-login"

export const ADMIN_MESSAGE = "If you do not want sign-in to pass through the publisher's issuer, stop and give your organization admin this message: this sign-in sends the reader through the publisher's issuer; keeping membership checks on the organization's own host means the organization runs its own issuer and its own GitHub App."

export function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    "\"": "&quot;",
    "'": "&#39;",
  })[c])
}

// Every value interpolated into a page goes through escapeHtml. Page bodies are built from
// these helpers or from literal markup in this file only.
const e = escapeHtml

// Content-Security-Policy for every page. No inline script or style; assets are same-origin.
// form-action also lists the forge origins, because a form GET to /authorize is redirected there.
export function pageCsp(formOrigins = []) {
  const forms = ["'self'", ...formOrigins].join(" ")
  return [
    "default-src 'none'",
    "style-src 'self'",
    "font-src 'self'",
    "img-src 'self'",
    `form-action ${forms}`,
    "frame-ancestors 'none'",
    "base-uri 'none'",
  ].join("; ")
}

export function page({ title, eyebrow, tone = "ok", lead, body }) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="robots" content="noindex">
<title>${e(title)} · Private Docs Login</title>
<link rel="preload" href="${e(ASSET_URLS.font)}" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="${e(ASSET_URLS.css)}">
<link rel="icon" type="image/svg+xml" href="${e(ASSET_URLS.favicon)}">
</head>
<body class="tone-${tone === "stop" ? "stop" : "ok"}">
<header class="site-header">
<img src="${e(ASSET_URLS.favicon)}" alt="" width="36" height="36">
<span class="brand">Private Docs Login<small>Sign-in for private documentation</small></span>
</header>
<main class="page">
<div class="panel">
<p class="eyebrow">${e(eyebrow)}</p>
<h1>${e(title)}</h1>
${lead ? `<p class="lead">${lead}</p>` : ""}
${body}
</div>
</main>
<footer class="site-footer">
<span>Operated by DevCentr</span>
<a href="${e(CONTRACT_DOC_URL)}">How login works</a>
<a href="mailto:${e(SUPPORT_EMAIL)}">${e(SUPPORT_EMAIL)}</a>
</footer>
</body>
</html>`
}

export function htmlResponse(status, title, body, options = {}) {
  return new Response(page({ title, body, ...options }), {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "content-security-policy": pageCsp(),
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
    },
  })
}

function steps(items) {
  return `<ol class="steps">\n${items.map((item) => `<li>${item}</li>`).join("\n")}\n</ol>`
}

function startAgain() {
  return "Go back to the documentation site and sign in again."
}

export function refusalPage({ forge, installUrl, optInUsername, instanceUrl }) {
  if (forge === "gitlab") {
    const name = optInUsername || "the opt-in user"
    return htmlResponse(403, "This group has not opted in", `
<h2>What to do next</h2>
${steps([
  `Ask an owner of your GitLab group to invite the user <strong>${e(name)}</strong> to the group. Guest access is enough.`,
  startAgain(),
])}
<p class="muted">Only groups that invited that user count. A group you belong to that has not invited it is left out, and a personal email address does not grant access.${instanceUrl ? ` The GitLab host for this sign-in is <span class="mono">${e(instanceUrl)}</span>.` : ""}</p>`, {
      eyebrow: "Sign-in stopped",
      tone: "stop",
      lead: "Private Docs Login could not sign you in. You are not a member of a GitLab group that has opted in.",
    })
  }
  return htmlResponse(403, "This organization has not installed the app", `
<h2>What to do next</h2>
${steps([
  "Ask an owner of your GitHub organization to install the app named Private Docs Login.",
  startAgain(),
])}
${installUrl ? `<div class="actions"><a class="button" href="${e(installUrl)}">Install Private Docs Login</a></div>` : ""}
<p class="muted">Membership of an organization that has installed the app is what counts. A personal email address does not grant access.</p>`, {
    eyebrow: "Sign-in stopped",
    tone: "stop",
    lead: "Private Docs Login could not sign you in. Your GitHub user is not a member of an organization that has installed this GitHub App.",
  })
}

export function noVerifiedEmailPage({ forge, instanceUrl }) {
  const fix = forge === "gitlab"
    ? `On GitLab${instanceUrl ? ` (<span class="mono">${e(instanceUrl)}</span>)` : ""}, open User settings, Emails, and confirm your primary address.`
    : `On GitHub, open <a href="https://github.com/settings/emails">Settings, Emails</a> and verify the address marked Primary.`
  return htmlResponse(403, "No verified primary email", `
<h2>What to do next</h2>
${steps([fix, startAgain()])}
<p class="muted">Only the verified primary address is sent to the documentation site. Other addresses on your account are not.</p>`, {
    eyebrow: "Sign-in stopped",
    tone: "stop",
    lead: "Private Docs Login could not sign you in. Your account has no verified primary email address, and the documentation site identifies readers by email.",
  })
}

function hiddenFields(hidden) {
  return Object.entries(hidden)
    .filter(([, v]) => v != null && v !== "")
    .map(([k, v]) => `<input type="hidden" name="${e(k)}" value="${e(v)}">`)
    .join("\n")
}

function contractLink() {
  return `<p class="muted">The full contract is <a href="${e(CONTRACT_DOC_URL)}">How login works and Run your own issuer</a>.</p>`
}

function connectExplanation() {
  return `
<ul class="plain">
<li>This sign-in uses one published GitHub App. Its only GitHub callback is this issuer. Customer documentation URLs are not entered on that app.</li>
<li>A private documentation site admits a reader only if the token names that organization. Installing the app lets this issuer name that organization's members in tokens for private documentation sites registered here. Each site checks for its own organization.</li>
<li>Reader sign-in, the fact of membership, and the return to a registered site pass through the publisher's issuer.</li>
</ul>
<details>
<summary>Before you continue</summary>
<p>${e(ADMIN_MESSAGE)}</p>
</details>
${contractLink()}`
}

const CONNECT_LEAD = "This is a login provider for private documentation sites that use OpenID Connect. It checks your GitHub or GitLab membership and sends you back to the site. An Antora site behind Cloudflare Access, or another OpenID Connect relying party, is one common setup."

export function connectAcceptancePage(hidden) {
  return htmlResponse(200, "Sign in to private documentation", `
${connectExplanation()}
<form class="actions" action="/authorize" method="get">
${hiddenFields(hidden)}
<input type="hidden" name="accepted" value="1">
<button class="button" type="submit">Continue to ${hidden.forge === "gitlab" ? "GitLab" : "GitHub"}</button>
</form>`, {
    eyebrow: "Sign in through the publisher's issuer",
    lead: CONNECT_LEAD,
  })
}

export function chooserPage(providers, hidden) {
  const fields = hiddenFields(hidden)
  const buttons = providers.map((p, index) => {
    const extra = p.instanceUrl
      ? `<input type="hidden" name="instance" value="${e(p.instanceUrl)}">`
      : ""
    return `<form id="${e(p.formId)}" action="/authorize" method="get">
${fields}
<input type="hidden" name="forge" value="${e(p.forge)}">
<input type="hidden" name="accepted" value="1">
${extra}
<button class="button${index === 0 ? "" : " secondary"}" type="submit">${e(p.label)}</button>
</form>`
  }).join("\n")
  return htmlResponse(200, "Choose where to sign in", `
${connectExplanation()}
<p>Choose GitHub or a GitLab host. You will come back here only if that organization or group has not opted in.</p>
<div class="actions">
${buttons}
</div>`, {
    eyebrow: "Sign in through the publisher's issuer",
    lead: CONNECT_LEAD,
  })
}

const SETUP_ACTIONS = {
  install: { eyebrow: "Installed", title: "Private Docs Login is installed" },
  update: { eyebrow: "Installation updated", title: "Private Docs Login is updated" },
  request: { eyebrow: "Install requested", title: "Your install request was sent" },
}

// GitHub sends the reader here after an install with installation_id and setup_action. Both are
// shown only after validation: the id must be digits, the action one of GitHub's three values.
export function installSetupPage({ issuer = "", installationId = "", setupAction = "", hasRegistration = false } = {}) {
  const id = /^\d{1,20}$/.test(String(installationId)) ? String(installationId) : ""
  const action = SETUP_ACTIONS[setupAction] ? setupAction : "install"
  const copy = SETUP_ACTIONS[action]
  const root = String(issuer).replace(/\/$/, "")
  const summary = `<dl class="settings">
${id ? `<dt>Installation</dt><dd>${e(id)}</dd>` : ""}
<dt>GitHub App</dt><dd>Private Docs Login</dd>
${root ? `<dt>Issuer</dt><dd>${e(root)}</dd>` : ""}
</dl>`
  if (action === "request") {
    return htmlResponse(200, copy.title, `
${summary}
<h2>What happens next</h2>
${steps([
  "An owner of the organization approves the request on GitHub.",
  "After approval, members can sign in to documentation sites that use this issuer and check for that organization.",
])}
${contractLink()}`, {
      eyebrow: copy.eyebrow,
      lead: "A login provider for OpenID Connect-enabled private sites. GitHub asked an organization owner to approve the install.",
    })
  }
  const accessFields = root ? `<dl class="settings">
<dt>Auth URL</dt><dd>${e(root)}/authorize</dd>
<dt>Token URL</dt><dd>${e(root)}/token</dd>
<dt>Certificate URL</dt><dd>${e(root)}/jwks</dd>
<dt>Scopes</dt><dd>openid email</dd>
<dt>Claims</dt><dd>email, groups</dd>
</dl>` : ""
  return htmlResponse(200, copy.title, `
${summary}
<h2>What this installation allows</h2>
<ul class="plain">
<li>Installing this app lets this issuer name members of this organization in tokens for private documentation sites registered with the issuer.</li>
<li>It does not add those members to someone else's documentation. Each site still checks for its own organization.</li>
<li>Reader sign-in, membership checks, and the return to a registered site pass through the publisher's host. To keep them on your own host, run your own issuer and your own GitHub App.</li>
</ul>
<h2>Connect your team docs</h2>
<p>An Antora site behind Cloudflare Access, or another OpenID Connect relying party, is one common setup. For Cloudflare Access:</p>
${steps([
  hasRegistration && root
    ? `Register your documentation site at <a href="${e(root)}/register">${e(root)}/register</a> to receive a client id and client secret (shown once, not stored on the issuer).`
    : "Configure your documentation site as a client in this issuer's config, or enable self-service registration.",
  "In Cloudflare Zero Trust, add an OpenID Connect login method with these values and that client id and secret.",
  `In the Access application for your docs, allow the OIDC claim <code>groups</code> with the value <code>github:github.com:&lt;your-organization&gt;</code> (or <code>github:github.com:&lt;your-organization&gt;/&lt;team-slug&gt;</code> for a single GitHub team).`,
])}
<p class="muted">Independent organizations are encouraged to self-host their own issuer (<code>private-docs-login github-manifest</code>) rather than sharing DevCentr's host.</p>
${accessFields}
<div class="actions">
<a class="button" href="${e(CONTRACT_DOC_URL)}">Read the setup guide</a>
<a class="button secondary" href="${e(APP_PAGE_URL)}">Manage the app on GitHub</a>
</div>
<p class="muted">A login provider for OpenID Connect-enabled private sites. The full contract is <a href="${e(CONTRACT_DOC_URL)}">How login works and Run your own issuer</a>.</p>`, {
    eyebrow: copy.eyebrow,
    lead: "Members of your organization can now sign in to private documentation sites that use this issuer and check for your organization.",
  })
}

export function badRedirectPage() {
  return htmlResponse(400, "This return address is not registered", `
<h2>What to do next</h2>
${steps([
  "If you followed a link, go back to the documentation site and start sign-in from there.",
  "If you run the documentation site, add the exact redirect URI to the issuer's client registration, then try again.",
])}`, {
    eyebrow: "Sign-in link problem",
    tone: "stop",
    lead: "This sign-in link uses a return address that is not registered for that client, so the issuer will not send you there.",
  })
}

export function forgeErrorPage(forge) {
  return htmlResponse(502, "Sign-in did not finish", `
<h2>What to do next</h2>
${steps([
  startAgain(),
  `If it keeps failing, write to <a href="mailto:${e(SUPPORT_EMAIL)}">${e(SUPPORT_EMAIL)}</a>. The issuer operator checks the app credentials.`,
])}`, {
    eyebrow: "Something went wrong",
    tone: "stop",
    lead: `${e(forge)} did not complete sign-in.`,
  })
}

export function orgRestrictedPage({ org, installUrl }) {
  return htmlResponse(403, "This site is limited to one organization", `
<h2>What to do next</h2>
${steps([
  `Sign in with a GitHub account that is a member of <span class="mono">${e(org)}</span>.`,
  "If that organization has not installed Private Docs Login, ask an owner to install it.",
  startAgain(),
])}
${installUrl ? `<div class="actions"><a class="button" href="${e(installUrl)}">Install Private Docs Login</a></div>` : ""}
<p class="muted">This site admits only members of that organization, and only after the organization has installed the app.</p>`, {
    eyebrow: "Sign-in stopped",
    tone: "stop",
    lead: "Private Docs Login could not sign you in. You are not a member of the organization this site requires, or that organization has not installed this GitHub App.",
  })
}

export function teamRestrictedPage({ org, team, installUrl }) {
  return htmlResponse(403, "This site is limited to one team", `
<h2>What to do next</h2>
${steps([
  `Sign in with a GitHub account that is a member of the <span class="mono">${e(org)}/${e(team)}</span> team.`,
  "If you should have access, ask an organization owner to add you to that GitHub team.",
  startAgain(),
])}
${installUrl ? `<div class="actions"><a class="button" href="${e(installUrl)}">Manage Private Docs Login</a></div>` : ""}
<p class="muted">This site admits only members of that GitHub team after the organization has installed the app. Other teams you belong to are not sent to this site.</p>`, {
    eyebrow: "Sign-in stopped",
    tone: "stop",
    lead: "Private Docs Login could not sign you in. Your GitHub user is not a member of the team this site requires.",
  })
}

export function userRestrictedPage() {
  return htmlResponse(403, "This site is limited to one person", `
<h2>What to do next</h2>
${steps([
  "Sign in with the GitHub account that registered this site.",
  startAgain(),
])}`, {
    eyebrow: "Sign-in stopped",
    tone: "stop",
    lead: "Private Docs Login could not sign you in. This site admits only the GitHub user who registered it.",
  })
}

export function registerFormPage({ error = "", kind = "org", org = "", team = "", rd = "" } = {}) {
  const orgChecked = kind !== "user"
  return htmlResponse(error ? 400 : 200, "Register a site", `
${error ? `<p class="error">${e(error)}</p>` : ""}
<p>This issues login credentials for a static site. Any static site can use them, including one behind Cloudflare Access. An Antora docs site is one example.</p>
<p>The issuer stores nothing about the site. The credentials are shown once.</p>
<form class="form" method="get" action="/register/start" toolname="register_site" tooldescription="Start GitHub sign-in to issue login credentials for a static site">
<fieldset>
<legend>Who may sign in</legend>
<label class="choice"><input type="radio" name="kind" value="org"${orgChecked ? " checked" : ""}> Members of an organization</label>
<label class="field">Organization login
<input type="text" name="org" value="${e(org)}" autocomplete="off" spellcheck="false">
</label>
<label class="field">Team slug (optional — leave blank for all organization members)
<input type="text" name="team" value="${e(team)}" autocomplete="off" spellcheck="false">
</label>
<label class="choice"><input type="radio" name="kind" value="user"${orgChecked ? "" : " checked"}> Only me (personal site)</label>
</fieldset>
<label class="field">Redirect URLs
<textarea name="rd" rows="4">${e(rd)}</textarea>
</label>
<p class="muted">One URL per line. For Cloudflare Access the URL is <span class="mono">https://&lt;team&gt;.cloudflareaccess.com/cdn-cgi/access/callback</span>.</p>
<div class="actions"><button class="button" type="submit">Continue to GitHub</button></div>
</form>`, {
    eyebrow: "Register a site",
    lead: "Sign in with GitHub to receive a client id and a client secret for this issuer.",
  })
}

export function registerOwnerPage({ org, installUrl }) {
  return htmlResponse(403, "Only an organization owner can register this site", `
<h2>What to do next</h2>
${steps([
  `Sign in as an owner of <span class="mono">${e(org)}</span>. GitHub reports that role as admin.`,
  "Install Private Docs Login on that organization if it is not installed yet.",
  "Open this registration page again and continue.",
])}
${installUrl ? `<div class="actions"><a class="button" href="${e(installUrl)}">Install Private Docs Login</a></div>` : ""}
<p class="muted">A member who is not an owner cannot register a site for the organization. The app must also be installed on the organization before readers can sign in.</p>`, {
    eyebrow: "Registration stopped",
    tone: "stop",
    lead: "Private Docs Login did not issue credentials. The person registering the site must be an owner of the organization, and the app must be installed on it.",
  })
}

export function registerCredentialsPage({ issuer, clientId, clientSecret, redirectUris, groupsClaim }) {
  const root = String(issuer).replace(/\/$/, "")
  const redirects = (redirectUris || []).map((uri) => `<li class="mono">${e(uri)}</li>`).join("\n")
  return htmlResponse(200, "Site credentials", `
<p>Copy these values now. The issuer does not keep the client secret. If you lose it, register the site again.</p>
<dl class="settings">
<dt>Client id</dt><dd>${e(clientId)}</dd>
<dt>Client secret</dt><dd>${e(clientSecret)}</dd>
<dt>Auth URL</dt><dd>${e(root)}/authorize</dd>
<dt>Token URL</dt><dd>${e(root)}/token</dd>
<dt>Certificate URL</dt><dd>${e(root)}/jwks</dd>
<dt>Discovery URL</dt><dd>${e(root)}/.well-known/openid-configuration</dd>
<dt>Groups claim</dt><dd>${e(groupsClaim)}</dd>
<dt>Scopes</dt><dd>openid email</dd>
</dl>
<h2>Redirect URLs</h2>
<ul class="plain">
${redirects}
</ul>
<p class="muted">The site should require the groups claim value above. The scopes are openid email.</p>`, {
    eyebrow: "Registration finished",
    lead: "These credentials let the site send readers to this issuer. They are shown once.",
  })
}
