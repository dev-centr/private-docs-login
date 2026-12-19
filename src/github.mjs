import { hostOf } from "./codec.mjs"

const API_VERSION = "2022-11-28"

function apiHeaders(token) {
  return {
    authorization: `Bearer ${token}`,
    accept: "application/vnd.github+json",
    "x-github-api-version": API_VERSION,
    "user-agent": "private-docs-login",
  }
}

export function organizationsFromInstallations(body, appId) {
  const wanted = Number(appId)
  return (body.installations || [])
    .filter((row) => Number(row.app_id) === wanted && row.account && row.account.type === "Organization")
    .map((row) => row.account.login)
}

export function teamsFromResponse(rows, installedOrgs) {
  const canonical = new Map()
  for (const org of installedOrgs || []) {
    if (org) canonical.set(String(org).toLowerCase(), String(org))
  }
  const seen = new Set()
  const out = []
  for (const row of Array.isArray(rows) ? rows : []) {
    const slug = row && row.slug ? String(row.slug) : ""
    const orgLogin = row && row.organization && row.organization.login ? String(row.organization.login) : ""
    const matchOrg = canonical.get(orgLogin.toLowerCase())
    if (!slug || !matchOrg) continue
    const key = `${matchOrg}/${slug}`.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    out.push(`${matchOrg}/${slug}`)
  }
  return out
}

export async function listInstalledTeams({ fetchImpl, apiBase, accessToken, installedOrgs }) {
  if (!installedOrgs || installedOrgs.length === 0) return []
  const root = apiBase.replace(/\/$/, "")
  const headers = apiHeaders(accessToken)
  const rows = []
  let url = `${root}/user/teams?per_page=100`
  for (let page = 0; page < 20 && url; page += 1) {
    const res = await fetchImpl(url, { headers })
    if (res.status === 403 || res.status === 404) return []
    if (!res.ok) throw new Error(`GitHub teams responded ${res.status}`)
    const body = await res.json()
    if (Array.isArray(body)) rows.push(...body)
    url = nextLink(res.headers.get("link"))
  }
  return teamsFromResponse(rows, installedOrgs)
}

export async function listInstalledOrganizations({ fetchImpl, apiBase, accessToken, appId }) {
  const root = apiBase.replace(/\/$/, "")
  const headers = apiHeaders(accessToken)
  const logins = []
  let url = `${root}/user/installations?per_page=100`
  for (let page = 0; page < 20 && url; page += 1) {
    const res = await fetchImpl(url, { headers })
    if (!res.ok) throw new Error(`GitHub installations responded ${res.status}`)
    const body = await res.json()
    logins.push(...organizationsFromInstallations(body, appId))
    url = nextLink(res.headers.get("link"))
  }
  return logins
}

// The primary address, only when GitHub has verified it. Needs the app's Email addresses (read) permission.
export function primaryVerifiedEmail(rows) {
  const row = (Array.isArray(rows) ? rows : []).find((item) => item && item.primary && item.verified && item.email)
  return row ? String(row.email) : ""
}

export async function fetchPrimaryEmail({ fetchImpl, apiBase, accessToken }) {
  const res = await fetchImpl(`${apiBase.replace(/\/$/, "")}/user/emails?per_page=100`, { headers: apiHeaders(accessToken) })
  if (!res.ok) throw new Error(`GitHub emails responded ${res.status}`)
  return primaryVerifiedEmail(await res.json())
}

function nextLink(header) {
  if (!header) return ""
  for (const part of header.split(",")) {
    const match = part.match(/<([^>]+)>;\s*rel="next"/)
    if (match) return match[1]
  }
  return ""
}

export function createGithubForge(options) {
  const web = options.webBase.replace(/\/$/, "")
  const api = options.apiBase.replace(/\/$/, "")
  return {
    id: "github",
    label: "GitHub",
    host: hostOf(web),
    installUrl: `${web}/apps/${options.slug}/installations/new`,
    async authorizationUrl({ redirectUri, state }) {
      const url = new URL(`${web}/login/oauth/authorize`)
      url.searchParams.set("client_id", options.clientId)
      url.searchParams.set("redirect_uri", redirectUri)
      url.searchParams.set("state", state)
      url.searchParams.set("allow_signup", "false")
      return url.toString()
    },
    async exchangeCode({ code, redirectUri }) {
      const tokenRes = await options.fetchImpl(`${web}/login/oauth/access_token`, {
        method: "POST",
        headers: {
          accept: "application/json",
          "content-type": "application/x-www-form-urlencoded",
          "user-agent": "private-docs-login",
        },
        body: new URLSearchParams({
          client_id: options.clientId,
          client_secret: options.clientSecret,
          code,
          redirect_uri: redirectUri,
        }),
      })
      if (!tokenRes.ok) throw new Error(`GitHub token responded ${tokenRes.status}`)
      const token = await tokenRes.json()
      if (!token.access_token) throw new Error("GitHub token response had no access token")
      return token.access_token
    },
    async userFromToken(accessToken) {
      const userRes = await options.fetchImpl(`${api}/user`, { headers: apiHeaders(accessToken) })
      if (!userRes.ok) throw new Error(`GitHub user responded ${userRes.status}`)
      return userRes.json()
    },
    async orgMembership(accessToken, org) {
      const res = await options.fetchImpl(
        `${api}/user/memberships/orgs/${encodeURIComponent(org)}`,
        { headers: apiHeaders(accessToken) },
      )
      let body = null
      try { body = await res.json() } catch { body = null }
      return { status: res.status, body }
    },
    async complete({ code, redirectUri }) {
      const accessToken = await this.exchangeCode({ code, redirectUri })
      const user = await this.userFromToken(accessToken)
      const email = await fetchPrimaryEmail({ fetchImpl: options.fetchImpl, apiBase: api, accessToken })
      const groups = await listInstalledOrganizations({
        fetchImpl: options.fetchImpl,
        apiBase: api,
        accessToken,
        appId: options.appId,
      })
      const teams = await listInstalledTeams({
        fetchImpl: options.fetchImpl,
        apiBase: api,
        accessToken,
        installedOrgs: groups,
      })
      return {
        subject: String(user.id),
        username: user.login || "",
        email,
        emailVerified: Boolean(email),
        groups,
        teams,
      }
    },
  }
}

export function githubManifest({ issuer, setupOrigin }) {
  const root = issuer.replace(/\/$/, "")
  const setup = setupOrigin.replace(/\/$/, "")
  return {
    name: "Private Docs Login",
    description: "A login provider for private documentation sites that use OpenID Connect. GitHub and GitLab org members sign in through their org's installation.",
    url: root,
    redirect_url: `${setup}/setup/github/callback`,
    callback_urls: [`${root}/github/callback`],
    setup_url: `${root}/github/setup`,
    public: true,
    // members: which organizations installed the app. emails: the verified primary address that
    // Cloudflare Access and other relying parties use to name the reader.
    default_permissions: { members: "read", emails: "read" },
  }
}
