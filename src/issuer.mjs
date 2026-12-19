import { hostOf, parseBasicClient, pkceS256, randomId, secretsEqual, signJwt } from "./codec.mjs"
import { mintClient, orgLoginOk, resolveClient, teamSlugOk, validateRedirectList } from "./clients.mjs"
import { deriveSealKeys, open, seal } from "./seal.mjs"
import { badRedirectPage, chooserPage, connectAcceptancePage, forgeErrorPage, installSetupPage, noVerifiedEmailPage, orgRestrictedPage, pageCsp, refusalPage, registerCredentialsPage, registerFormPage, registerOwnerPage, teamRestrictedPage, userRestrictedPage } from "./html.mjs"
import { assetResponse } from "./assets.mjs"
import { memoryStore } from "./store.mjs"

const REQUEST_TTL = 10 * 60 * 1000
const CODE_TTL = 5 * 60 * 1000
const TOKEN_TTL = 10 * 60

export function createIssuer(options) {
  const now = options.now || (() => Date.now())
  const stores = options.stores || {}
  const requests = options.requests || stores.requests || memoryStore(now)
  const codes = options.codes || stores.codes || memoryStore(now)
  const accessTokens = options.accessTokens || stores.accessTokens || memoryStore(now)
  const storageLabel = stores.label || "memory"
  const signingKeys = [options.publicJwk, ...(options.previousPublicJwks || [])].filter(Boolean)
  const issuer = options.issuer.replace(/\/$/, "")
  const groupsClaim = options.groupsClaim || "groups"
  const registration = options.registration || null
  const providers = [
    ...(options.github ? [options.github] : []),
    ...((options.gitlab || [])),
  ]

  // A form GET to /authorize is redirected to the forge, so form-action allows those origins too.
  const formOrigins = [...new Set(providers.map((provider) => {
    try { return new URL(provider.instanceUrl || `https://${provider.host}`).origin } catch { return "" }
  }).filter(Boolean))]
  const csp = pageCsp(formOrigins)

  let sealKeysReady = null
  function sealKeys() {
    if (!registration) return Promise.resolve(null)
    if (!sealKeysReady) sealKeysReady = deriveSealKeys(registration)
    return sealKeysReady
  }

  async function handle(request) {
    const response = await route(request)
    if ((response.headers.get("content-type") || "").startsWith("text/html")) {
      response.headers.set("content-security-policy", csp)
    }
    return response
  }

  async function route(request) {
    const url = new URL(request.url)
    if ((request.method === "GET" || request.method === "HEAD") && (url.pathname.startsWith("/assets/") || url.pathname.startsWith("/favicon."))) {
      const asset = assetResponse(url.pathname, request.method)
      if (asset) return asset
    }
    if (request.method === "GET" && url.pathname === "/.well-known/openid-configuration") {
      return json(discovery(issuer, groupsClaim))
    }
    if (request.method === "GET" && url.pathname === "/jwks") return jwks(signingKeys)
    if (request.method === "GET" && url.pathname === "/github/setup") {
      return installSetupPage({
        issuer,
        installationId: url.searchParams.get("installation_id") || "",
        setupAction: url.searchParams.get("setup_action") || "",
        hasRegistration: Boolean(registration),
      })
    }
    if (request.method === "GET" && url.pathname === "/register") return registerPage()
    if (request.method === "GET" && url.pathname === "/register/start") return registerStart(url)
    if (request.method === "GET" && url.pathname === "/authorize") return authorize(url)
    if (request.method === "GET" && (url.pathname === "/github/callback" || url.pathname === "/gitlab/callback")) {
      return callback(url)
    }
    if (request.method === "POST" && url.pathname === "/token") return token(request)
    if (request.method === "GET" && url.pathname === "/userinfo") return userinfo(request)
    if (request.method === "GET" && url.pathname === "/health") return json({ ok: true })
    if (request.method === "GET" && url.pathname === "/healthz") return healthz()
    return json({ error: "not_found" }, 404)
  }

  async function findClient(id) {
    const listed = (options.clients || []).find((client) => client.id === id)
    if (listed) return listed
    if (registration) return resolveClient(registration, id)
    return null
  }

  async function expectedSecret(client) {
    if (!client) return ""
    if (client.dynamic) return client.expectedSecret()
    return client.secret
  }

  function registerPage() {
    if (!registration) return json({ error: "not_found" }, 404)
    return registerFormPage()
  }

  async function registerStart(url) {
    if (!registration) return json({ error: "not_found" }, 404)
    const kind = url.searchParams.get("kind") || ""
    const org = (url.searchParams.get("org") || "").trim()
    const team = (url.searchParams.get("team") || "").trim()
    const rdText = url.searchParams.get("rd") || ""
    const lines = rdText.split(/\r?\n/).map((line) => line.trim()).filter(Boolean)
    const form = { kind: kind === "user" ? "user" : "org", org, team, rd: rdText }
    if (kind !== "org" && kind !== "user") {
      return registerFormPage({ ...form, error: "Choose who may sign in: members of an organization, or only you." })
    }
    if (kind === "org" && !orgLoginOk(org)) {
      return registerFormPage({ ...form, error: "Enter a GitHub organization login. Use letters, digits, and hyphens, starting with a letter or digit." })
    }
    if (kind === "org" && team && !teamSlugOk(team)) {
      return registerFormPage({ ...form, error: "Enter a GitHub team slug using letters, digits, hyphens, and underscores, or leave it blank for the whole organization." })
    }
    const rd = validateRedirectList(lines)
    if (!rd) {
      return registerFormPage({ ...form, error: "Enter one to ten redirect URLs, one per line. Use https, or http only for localhost or 127.0.0.1. Do not include a hash or a username." })
    }
    const github = options.github
    if (!github) return json({ error: "invalid_request", error_description: "GitHub is not configured" }, 400)
    const keys = await sealKeys()
    const state = await seal(keys, registration.currentVersion, {
      typ: "state",
      p: "register",
      kind,
      org: kind === "org" ? org : "",
      team: kind === "org" ? team : "",
      rd,
      exp: now() + REQUEST_TTL,
    })
    const location = await github.authorizationUrl({
      redirectUri: `${issuer}/github/callback`,
      state,
    })
    return redirect(location)
  }

  async function authorize(url) {
    const params = url.searchParams
    const client = await findClient(params.get("client_id"))
    if (!client) return json({ error: "unauthorized_client" }, 400)
    const redirectUri = params.get("redirect_uri") || ""
    if (!client.redirectUris.includes(redirectUri)) return badRedirectPage()
    if ((params.get("response_type") || "code") !== "code") return json({ error: "unsupported_response_type" }, 400)
    const scope = params.get("scope") || "openid"
    if (!scope.split(" ").includes("openid")) return json({ error: "invalid_scope" }, 400)
    const forgeId = params.get("forge")
    const instance = params.get("instance")
    const matches = providers.filter((provider) => {
      if (forgeId && provider.id !== forgeId) return false
      if (provider.id === "gitlab" && instance && provider.instanceUrl !== instance.replace(/\/$/, "")) return false
      return true
    })
    if (matches.length === 0) return json({ error: "invalid_request", error_description: "unknown forge" }, 400)
    const pendingFields = {
      client_id: client.id,
      redirect_uri: redirectUri,
      response_type: "code",
      scope,
      state: params.get("state") || "",
      nonce: params.get("nonce") || "",
      code_challenge: params.get("code_challenge") || "",
      code_challenge_method: params.get("code_challenge_method") || "",
    }
    if (matches.length > 1) {
      return chooserPage(matches.map((provider, index) => ({
        forge: provider.id,
        label: provider.label,
        instanceUrl: provider.instanceUrl || "",
        formId: `forge-${index}`,
      })), pendingFields)
    }
    const provider = matches[0]
    if (params.get("accepted") !== "1") {
      return connectAcceptancePage({
        ...pendingFields,
        forge: provider.id,
        instance: provider.instanceUrl || "",
      })
    }
    const pending = {
      clientId: client.id,
      redirectUri,
      clientState: params.get("state") || "",
      nonce: params.get("nonce") || "",
      codeChallenge: params.get("code_challenge") || "",
      codeChallengeMethod: params.get("code_challenge_method") || "",
      providerId: provider.id,
      instanceUrl: provider.instanceUrl || "",
    }
    let state
    if (registration) {
      const keys = await sealKeys()
      state = await seal(keys, registration.currentVersion, { typ: "state", ...pending, exp: now() + REQUEST_TTL })
    } else {
      state = randomId()
      await requests.put(state, pending, REQUEST_TTL)
    }
    const location = await provider.authorizationUrl({
      redirectUri: `${issuer}${provider.id === "github" ? "/github/callback" : "/gitlab/callback"}`,
      state,
    })
    return redirect(location)
  }

  async function pendingFromState(state) {
    if (registration && String(state).startsWith("s")) {
      const opened = await open(await sealKeys(), state, "state", now())
      if (opened) return opened
    }
    return requests.take(state)
  }

  async function registerCallback(pending, url) {
    const github = options.github
    if (!github) return json({ error: "invalid_request" }, 400)
    const code = url.searchParams.get("code")
    if (!code) return forgeErrorPage(github.label)
    let accessToken
    let user
    try {
      accessToken = await github.exchangeCode({
        code,
        redirectUri: `${issuer}/github/callback`,
      })
      user = await github.userFromToken(accessToken)
    } catch {
      return forgeErrorPage(github.label)
    }
    const login = user && user.login ? String(user.login) : ""
    if (!login) return forgeErrorPage(github.label)
    let acct
    if (pending.kind === "org") {
      let membership
      try {
        membership = await github.orgMembership(accessToken, pending.org)
      } catch {
        return forgeErrorPage(github.label)
      }
      const body = membership.body || {}
      const orgLogin = body.organization && body.organization.login ? String(body.organization.login) : ""
      if (membership.status === 404 || membership.status === 403 || membership.status !== 200 || body.state !== "active" || body.role !== "admin" || !orgLogin) {
        return registerOwnerPage({ org: orgLogin || pending.org, installUrl: github.installUrl })
      }
      acct = { t: "org", l: orgLogin, ...(pending.team ? { m: pending.team } : {}), f: "github", h: "github.com" }
    } else if (pending.kind === "user") {
      acct = { t: "user", l: login, f: "github", h: "github.com" }
    } else {
      return json({ error: "invalid_request" }, 400)
    }
    const minted = await mintClient({ registration, rd: pending.rd, acct, now })
    const groupsClaimValue = acct.m
      ? `github:github.com:${acct.l}/${acct.m}`
      : `github:github.com:${acct.l}`
    return registerCredentialsPage({
      issuer,
      clientId: minted.clientId,
      clientSecret: minted.clientSecret,
      redirectUris: pending.rd,
      groupsClaim: groupsClaimValue,
    })
  }

  function groupsForClient(client, login, provider, names, teamNames = []) {
    const acct = client && client.acct
    if (client && client.dynamic && acct && acct.t === "org") {
      const match = names.find((name) => String(name).toLowerCase() === String(acct.l).toLowerCase())
      if (!match) return { refuse: orgRestrictedPage({ org: acct.l, installUrl: provider.installUrl }) }
      if (acct.m) {
        const wanted = `${match}/${acct.m}`.toLowerCase()
        const teamMatch = teamNames.find((entry) => String(entry).toLowerCase() === wanted)
        if (!teamMatch) return { refuse: teamRestrictedPage({ org: match, team: acct.m, installUrl: provider.installUrl }) }
        return { groups: [`github:${provider.host}:${teamMatch}`] }
      }
      return { groups: [`github:${provider.host}:${match}`] }
    }
    if (client && client.dynamic && acct && acct.t === "user") {
      if (String(login.username || "").toLowerCase() !== String(acct.l).toLowerCase()) {
        return { refuse: userRestrictedPage() }
      }
      return { groups: [`github:${provider.host}:${login.username}`] }
    }
    if (names.length === 0) {
      return {
        refuse: refusalPage({
          forge: provider.id,
          installUrl: provider.installUrl,
          optInUsername: provider.optInUsername,
          instanceUrl: provider.instanceUrl,
        }),
      }
    }
    const prefix = provider.id === "github" ? "github" : "gitlab"
    const groups = names.map((name) => `${prefix}:${provider.host}:${name}`)
    if (provider.id === "github" && Array.isArray(teamNames) && teamNames.length > 0) {
      const seen = new Set(groups.map((value) => value.toLowerCase()))
      for (const teamName of teamNames) {
        const entry = `github:${provider.host}:${teamName}`
        if (seen.has(entry.toLowerCase())) continue
        seen.add(entry.toLowerCase())
        groups.push(entry)
      }
    }
    return { groups }
  }

  async function callback(url) {
    const state = url.searchParams.get("state") || ""
    const pending = await pendingFromState(state)
    if (!pending) return json({ error: "invalid_request", error_description: "unknown or expired sign-in" }, 400)
    if (pending.p === "register") return registerCallback(pending, url)
    const provider = providers.find((item) => item.id === pending.providerId && (item.instanceUrl || "") === pending.instanceUrl)
    if (!provider) return json({ error: "invalid_request" }, 400)
    const code = url.searchParams.get("code")
    if (!code) return forgeErrorPage(provider.label)
    let login
    try {
      login = await provider.complete({
        code,
        redirectUri: `${issuer}${provider.id === "github" ? "/github/callback" : "/gitlab/callback"}`,
      })
    } catch {
      return forgeErrorPage(provider.label)
    }
    const client = await findClient(pending.clientId)
    const decided = groupsForClient(client, login, provider, login.groups || [], login.teams || [])
    if (decided.refuse) return decided.refuse
    // Cloudflare Access names readers by email, so a sign-in without a verified primary address stops here.
    if (!login.email || login.emailVerified !== true) {
      return noVerifiedEmailPage({ forge: provider.id, instanceUrl: provider.instanceUrl })
    }
    const prefix = provider.id === "github" ? "github" : "gitlab"
    const record = {
      ...pending,
      subject: `${prefix}:${provider.host}:${login.subject}`,
      username: login.username,
      email: login.email,
      groups: decided.groups,
      forge: provider.id,
    }
    delete record.typ
    delete record.exp
    delete record.p
    let authCode
    if (registration) {
      const keys = await sealKeys()
      authCode = await seal(keys, registration.currentVersion, {
        typ: "code",
        jti: randomId(),
        ...record,
        exp: now() + CODE_TTL,
      })
    } else {
      authCode = randomId()
      await codes.put(authCode, record, CODE_TTL)
    }
    const dest = new URL(pending.redirectUri)
    dest.searchParams.set("code", authCode)
    if (pending.clientState) dest.searchParams.set("state", pending.clientState)
    return redirect(dest.toString())
  }

  async function token(request) {
    const form = new URLSearchParams(await request.text())
    if (form.get("grant_type") !== "authorization_code") return json({ error: "unsupported_grant_type" }, 400)
    const auth = await authenticateClient(request, form)
    if (auth.response) return auth.response
    const client = auth.client
    const presented = form.get("code") || ""
    let record = null
    if (registration) {
      const opened = await open(await sealKeys(), presented, "code", now())
      if (opened) {
        const claimed = await codes.claim(opened.jti, CODE_TTL)
        if (!claimed) return json({ error: "invalid_grant" }, 400)
        record = opened
      }
    }
    if (!record) record = await codes.take(presented)
    if (!record || record.clientId !== client.id) return json({ error: "invalid_grant" }, 400)
    if (form.get("redirect_uri") !== record.redirectUri) return json({ error: "invalid_grant" }, 400)
    if (record.codeChallenge) {
      const verifier = form.get("code_verifier") || ""
      const method = record.codeChallengeMethod || "S256"
      if (method !== "S256") return json({ error: "invalid_request" }, 400)
      if (await pkceS256(verifier) !== record.codeChallenge) return json({ error: "invalid_grant" }, 400)
    }
    const issued = now()
    const payload = {
      iss: issuer,
      sub: record.subject,
      aud: client.id,
      iat: Math.floor(issued / 1000),
      exp: Math.floor(issued / 1000) + TOKEN_TTL,
      preferred_username: record.username,
      email: record.email,
      email_verified: true,
      [groupsClaim]: record.groups,
      forge: record.forge,
    }
    if (record.nonce) payload.nonce = record.nonce
    const idToken = await signJwt(options.privateKey, payload, options.kid)
    let accessToken
    if (registration) {
      const keys = await sealKeys()
      accessToken = await seal(keys, registration.currentVersion, {
        typ: "at",
        ...payload,
        exp: issued + TOKEN_TTL * 1000,
      })
    } else {
      accessToken = randomId()
      await accessTokens.put(accessToken, payload, TOKEN_TTL * 1000)
    }
    return json({
      access_token: accessToken,
      token_type: "Bearer",
      expires_in: TOKEN_TTL,
      id_token: idToken,
    })
  }

  // client_secret_basic or client_secret_post, never both in one request (RFC 6749 section 2.3).
  async function authenticateClient(request, form) {
    const basic = parseBasicClient(request.headers.get("authorization"))
    const challenge = { "www-authenticate": 'Basic realm="private-docs-login", charset="UTF-8"' }
    if (basic) {
      if (form.has("client_secret")) {
        return { response: json({ error: "invalid_request", error_description: "use one client authentication method" }, 400) }
      }
      if (basic.error) return { response: json({ error: "invalid_client" }, 401, challenge) }
      if (form.has("client_id") && form.get("client_id") !== basic.id) {
        return { response: json({ error: "invalid_request", error_description: "client_id does not match the Authorization header" }, 400) }
      }
      const client = await findClient(basic.id)
      const ok = await secretsEqual(await expectedSecret(client), basic.secret)
      if (!client || !ok) return { response: json({ error: "invalid_client" }, 401, challenge) }
      return { client }
    }
    const client = await findClient(form.get("client_id"))
    const ok = await secretsEqual(await expectedSecret(client), form.get("client_secret") || "")
    if (!client || !ok) return { response: json({ error: "invalid_client" }, 401) }
    return { client }
  }

  async function userinfo(request) {
    const header = request.headers.get("authorization") || ""
    const token = header.toLowerCase().startsWith("bearer ") ? header.slice(7) : ""
    let payload = null
    if (registration && token) payload = await open(await sealKeys(), token, "at", now())
    if (!payload) payload = token ? await accessTokens.peek(token) : null
    if (!payload) return json({ error: "invalid_token" }, 401)
    return json({
      sub: payload.sub,
      preferred_username: payload.preferred_username,
      email: payload.email,
      email_verified: payload.email_verified,
      [groupsClaim]: payload[groupsClaim],
      forge: payload.forge,
    })
  }

  async function healthz() {
    // Liveness plus a storage round trip. Names no secret, key material, or client.
    let storage = "ok"
    try {
      await Promise.all([requests.ping(), codes.ping(), accessTokens.ping()])
    } catch {
      storage = "error"
    }
    const ok = storage === "ok" && signingKeys.length > 0
    return json({ ok, issuer, storage: storageLabel, state: storage, kid: options.kid || "" }, ok ? 200 : 503)
  }

  return { handle }
}

function jwks(keys) {
  return new Response(JSON.stringify({ keys }), {
    status: 200,
    headers: { "content-type": "application/json", "cache-control": "public, max-age=300" },
  })
}

function discovery(issuer, groupsClaim) {
  return {
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/token`,
    userinfo_endpoint: `${issuer}/userinfo`,
    jwks_uri: `${issuer}/jwks`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code"],
    subject_types_supported: ["public"],
    id_token_signing_alg_values_supported: ["RS256"],
    scopes_supported: ["openid", "email", "profile"],
    claims_supported: ["sub", "iss", "aud", "exp", "iat", "nonce", "preferred_username", "email", "email_verified", groupsClaim, "forge"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
  }
}

function json(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store", ...extraHeaders },
  })
}

function redirect(location) {
  return new Response(null, { status: 302, headers: { location, "cache-control": "no-store" } })
}

export function groupPrefix(forge, host, name) {
  return `${forge}:${host}:${name}`
}

export { hostOf }
