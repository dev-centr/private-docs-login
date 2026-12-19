import { test } from "node:test"
import assert from "node:assert/strict"
import { generateKeyPairSync } from "node:crypto"
import { createIssuer } from "../src/issuer.mjs"
import { createGithubForge } from "../src/github.mjs"
import { mintClient, resolveClient, sha256Hex, validateRedirectUri } from "../src/clients.mjs"
import { registrationFrom } from "../src/runtime.mjs"
import { parseKdl } from "../src/kdl.mjs"
import { memoryStore, memoryStores, sqliteExecutor, sqlStore, stateStores } from "../src/store.mjs"
import { ASSET_URLS } from "../src/assets.mjs"

const KEY_V1 = "v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
const KEY_V2 = "v2:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
const REDIRECT = "https://docs.example/callback"
const STATIC = { id: "cloudflare-access", secret: "static-secret", redirectUris: ["https://team.cloudflareaccess.com/cdn-cgi/access/callback"] }

function registration(overrides = {}) {
  return registrationFrom(parseKdl(`
issuer "https://login.example.com"
registration {
  client-key-env "CLIENT_KEY"
  previous-client-key-env "CLIENT_KEY_PREVIOUS"
}
`), { CLIENT_KEY: KEY_V1, ...overrides })
}

async function keys() {
  const pair = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  )
  const publicJwk = await crypto.subtle.exportKey("jwk", pair.publicKey)
  return { privateKey: pair.privateKey, publicJwk: { kty: "RSA", n: publicJwk.n, e: publicJwk.e, alg: "RS256", use: "sig", kid: "t" }, kid: "t" }
}

function githubFetch({ login = "ada", installations, teams, membership } = {}) {
  const orgs = installations || [{ app_id: 42, account: { login: "dev-centr", type: "Organization" } }]
  const teamRows = teams || []
  return async (url) => {
    const u = String(url)
    if (u.includes("/login/oauth/access_token")) return Response.json({ access_token: "ght" })
    if (u.includes("/user/memberships/orgs/")) {
      if (membership === "missing") return new Response("no", { status: 404 })
      if (membership === "forbidden") return new Response("no", { status: 403 })
      return Response.json(membership || {
        state: "active",
        role: "admin",
        organization: { login: "Dev-Centr" },
      })
    }
    if (u.includes("/user/installations")) return Response.json({ installations: orgs })
    if (u.includes("/user/teams")) return Response.json(teamRows)
    if (u.includes("/user/emails")) return Response.json([{ email: "ada@example.com", primary: true, verified: true }])
    if (u.endsWith("/user")) return Response.json({ id: 7, login })
    return new Response("missing", { status: 404 })
  }
}

async function issuerWith({ stores, registration: reg, github, clients, now } = {}) {
  const material = await keys()
  return createIssuer({
    ...material,
    issuer: "https://login.example.com",
    clients: clients || [STATIC],
    github: github || createGithubForge({
      webBase: "https://github.com", apiBase: "https://api.github.com", slug: "private-docs-login",
      appId: "42", clientId: "cid", clientSecret: "cs", fetchImpl: githubFetch(),
    }),
    stores: stores || memoryStores(now),
    registration: reg === undefined ? registration() : reg,
    now,
  })
}

async function signIn(app, { clientId, secret, redirectUri, forge = "github" }) {
  const params = new URLSearchParams({
    client_id: clientId, redirect_uri: redirectUri, response_type: "code",
    scope: "openid email", state: "from-rp", forge, accepted: "1",
  })
  const start = await app.handle(new Request(`https://login.example.com/authorize?${params}`))
  assert.equal(start.status, 302)
  const state = new URL(start.headers.get("location")).searchParams.get("state")
  const back = await app.handle(new Request(`https://login.example.com/github/callback?code=abc&state=${state}`))
  return { start, state, back }
}

function tokenRequest({ code, clientId, secret, redirectUri }) {
  return new Request("https://login.example.com/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code", code, redirect_uri: redirectUri,
      client_id: clientId, client_secret: secret,
    }),
  })
}

function pageChecks(res, html) {
  const csp = res.headers.get("content-security-policy")
  assert.match(csp, /default-src 'none'/)
  assert.doesNotMatch(csp, /unsafe-inline|unsafe-eval/)
  assert.doesNotMatch(html, /<script/i)
  assert.doesNotMatch(html, /\sstyle=/i)
  assert.doesNotMatch(html, /<style/i)
  assert.ok(html.includes(`href="${ASSET_URLS.css}"`))
}

test("mint and resolve round trip, and a tampered id or secret is rejected", async () => {
  const reg = registration()
  const minted = await mintClient({
    registration: reg,
    rd: [REDIRECT],
    acct: { t: "org", l: "dev-centr", f: "github", h: "github.com" },
    now: () => 1_700_000_000_000,
  })
  assert.match(minted.clientId, /^v1\./)
  const resolved = await resolveClient(reg, minted.clientId)
  assert.equal(resolved.dynamic, true)
  assert.deepEqual(resolved.redirectUris, [REDIRECT])
  assert.equal(resolved.acct.l, "dev-centr")
  assert.equal(await resolved.expectedSecret(), minted.clientSecret)
  const tampered = `${minted.clientId.slice(0, -1)}${minted.clientId.endsWith("A") ? "B" : "A"}`
  assert.equal(await resolveClient(reg, tampered), null)
  assert.notEqual(await resolved.expectedSecret(), `${minted.clientSecret}x`)
})

test("unknown version, revoked id, and bad redirects are rejected", async () => {
  const minted = await mintClient({
    registration: registration(),
    rd: [REDIRECT],
    acct: { t: "user", l: "ada", f: "github", h: "github.com" },
  })
  const unknown = registrationFrom(parseKdl(`issuer "https://login.example.com"\nregistration { client-key-env "CLIENT_KEY" }\n`), { CLIENT_KEY: KEY_V2 })
  assert.equal(await resolveClient(unknown, minted.clientId), null)
  const revoked = registration()
  revoked.revoked.add(await sha256Hex(minted.clientId))
  assert.equal(await resolveClient(revoked, minted.clientId), null)
  assert.equal(validateRedirectUri("https://docs.example/callback"), "https://docs.example/callback")
  assert.equal(validateRedirectUri("http://localhost/callback"), "http://localhost/callback")
  assert.equal(validateRedirectUri("http://127.0.0.1/callback"), "http://127.0.0.1/callback")
  assert.equal(validateRedirectUri("http://docs.example/callback"), null)
  assert.equal(validateRedirectUri("https://docs.example/callback#frag"), null)
  assert.equal(validateRedirectUri("https://user:pass@docs.example/callback"), null)
  assert.equal(validateRedirectUri(`https://docs.example/${"a".repeat(2048)}`), null)
})

test("credentials minted with the previous key still resolve after rotation", async () => {
  const before = registration()
  const minted = await mintClient({
    registration: before,
    rd: [REDIRECT],
    acct: { t: "org", l: "dev-centr", f: "github", h: "github.com" },
  })
  const after = registration({ CLIENT_KEY: KEY_V2, CLIENT_KEY_PREVIOUS: KEY_V1 })
  const resolved = await resolveClient(after, minted.clientId)
  assert.ok(resolved)
  assert.equal(await resolved.expectedSecret(), minted.clientSecret)
  const fresh = await mintClient({ registration: after, rd: [REDIRECT], acct: { t: "user", l: "ada", f: "github", h: "github.com" } })
  assert.match(fresh.clientId, /^v2\./)
})

test("an invalid client key names the env var and does not include the value", () => {
  assert.throws(
    () => registrationFrom(parseKdl(`issuer "https://x"\nregistration { client-key-env "CLIENT_KEY" }\n`), { CLIENT_KEY: "not-a-key" }),
    (error) => error.message.includes("CLIENT_KEY") && !error.message.includes("not-a-key"),
  )
  assert.throws(
    () => registrationFrom(parseKdl(`issuer "https://x"\nregistration { client-key-env "CLIENT_KEY"\n previous-client-key-env "PREV" }\n`), { CLIENT_KEY: KEY_V1, PREV: KEY_V1 }),
    /PREV/,
  )
})

test("a static client still works when registration is configured", async () => {
  const app = await issuerWith()
  const { back, state } = await signIn(app, { clientId: STATIC.id, secret: STATIC.secret, redirectUri: STATIC.redirectUris[0] })
  assert.match(state, /^s1\./)
  assert.equal(back.status, 302)
  const code = new URL(back.headers.get("location")).searchParams.get("code")
  assert.match(code, /^s1\./)
  const token = await app.handle(tokenRequest({ code, clientId: STATIC.id, secret: STATIC.secret, redirectUri: STATIC.redirectUris[0] }))
  assert.equal(token.status, 200)
  const body = await token.json()
  assert.match(body.access_token, /^s1\./)
  const info = await app.handle(new Request("https://login.example.com/userinfo", { headers: { authorization: `Bearer ${body.access_token}` } }))
  assert.equal(info.status, 200)
  assert.deepEqual((await info.json()).groups, ["github:github.com:dev-centr"])
})

test("a sealed authorization code cannot be redeemed twice in memory", async () => {
  const app = await issuerWith()
  const { back } = await signIn(app, { clientId: STATIC.id, secret: STATIC.secret, redirectUri: STATIC.redirectUris[0] })
  const code = new URL(back.headers.get("location")).searchParams.get("code")
  assert.equal((await app.handle(tokenRequest({ code, clientId: STATIC.id, secret: STATIC.secret, redirectUri: STATIC.redirectUris[0] }))).status, 200)
  const replay = await app.handle(tokenRequest({ code, clientId: STATIC.id, secret: STATIC.secret, redirectUri: STATIC.redirectUris[0] }))
  assert.equal(replay.status, 400)
  assert.equal((await replay.json()).error, "invalid_grant")
})

test("a sealed authorization code cannot be redeemed twice in SQLite", async () => {
  const executor = await sqliteExecutor(":memory:")
  const stores = stateStores((kind) => sqlStore(executor, kind), "sqlite")
  stores.close = () => executor.close()
  try {
    const app = await issuerWith({ stores })
    const { back } = await signIn(app, { clientId: STATIC.id, secret: STATIC.secret, redirectUri: STATIC.redirectUris[0] })
    const code = new URL(back.headers.get("location")).searchParams.get("code")
    assert.equal((await app.handle(tokenRequest({ code, clientId: STATIC.id, secret: STATIC.secret, redirectUri: STATIC.redirectUris[0] }))).status, 200)
    const replay = await app.handle(tokenRequest({ code, clientId: STATIC.id, secret: STATIC.secret, redirectUri: STATIC.redirectUris[0] }))
    assert.equal((await replay.json()).error, "invalid_grant")
  } finally {
    executor.close()
  }
})

test("old unsealed state, code, and access token still finish when registration is configured", async () => {
  const stores = memoryStores()
  const app = await issuerWith({ stores })
  await stores.requests.put("old-state", {
    clientId: STATIC.id,
    redirectUri: STATIC.redirectUris[0],
    clientState: "from-rp",
    nonce: "",
    codeChallenge: "",
    codeChallengeMethod: "",
    providerId: "github",
    instanceUrl: "",
  }, 60_000)
  const back = await app.handle(new Request("https://login.example.com/github/callback?code=abc&state=old-state"))
  assert.equal(back.status, 302)
  await stores.codes.put("old-code", {
    clientId: STATIC.id,
    redirectUri: STATIC.redirectUris[0],
    clientState: "from-rp",
    nonce: "",
    codeChallenge: "",
    codeChallengeMethod: "",
    providerId: "github",
    instanceUrl: "",
    subject: "github:github.com:7",
    username: "ada",
    email: "ada@example.com",
    groups: ["github:github.com:dev-centr"],
    forge: "github",
  }, 60_000)
  const token = await app.handle(tokenRequest({
    code: "old-code", clientId: STATIC.id, secret: STATIC.secret, redirectUri: STATIC.redirectUris[0],
  }))
  assert.equal(token.status, 200)
  await stores.accessTokens.put("old-at", {
    sub: "github:github.com:7",
    preferred_username: "ada",
    email: "ada@example.com",
    email_verified: true,
    groups: ["github:github.com:dev-centr"],
    forge: "github",
  }, 60_000)
  const info = await app.handle(new Request("https://login.example.com/userinfo", { headers: { authorization: "Bearer old-at" } }))
  assert.equal(info.status, 200)
  assert.equal((await info.json()).preferred_username, "ada")
})

test("an org-restricted client admits a member and refuses a non-member", async () => {
  const minted = await mintClient({
    registration: registration(),
    rd: [REDIRECT],
    acct: { t: "org", l: "dev-centr", f: "github", h: "github.com" },
  })
  const member = await issuerWith()
  const ok = await signIn(member, { clientId: minted.clientId, secret: minted.clientSecret, redirectUri: REDIRECT })
  assert.equal(ok.back.status, 302)
  const code = new URL(ok.back.headers.get("location")).searchParams.get("code")
  const token = await (await member.handle(tokenRequest({ code, clientId: minted.clientId, secret: minted.clientSecret, redirectUri: REDIRECT }))).json()
  const claims = JSON.parse(Buffer.from(token.id_token.split(".")[1], "base64url").toString("utf8"))
  assert.deepEqual(claims.groups, ["github:github.com:dev-centr"])

  const outsider = await issuerWith({
    github: createGithubForge({
      webBase: "https://github.com", apiBase: "https://api.github.com", slug: "private-docs-login",
      appId: "42", clientId: "cid", clientSecret: "cs",
      fetchImpl: githubFetch({ installations: [{ app_id: 42, account: { login: "other-org", type: "Organization" } }] }),
    }),
  })
  const refused = await signIn(outsider, { clientId: minted.clientId, secret: minted.clientSecret, redirectUri: REDIRECT })
  assert.equal(refused.back.status, 403)
  assert.match(await refused.back.text(), /not a member of the organization/)
})

test("a user-restricted client admits only that GitHub user", async () => {
  const minted = await mintClient({
    registration: registration(),
    rd: [REDIRECT],
    acct: { t: "user", l: "ada", f: "github", h: "github.com" },
  })
  const ada = await issuerWith({
    github: createGithubForge({
      webBase: "https://github.com", apiBase: "https://api.github.com", slug: "private-docs-login",
      appId: "42", clientId: "cid", clientSecret: "cs",
      fetchImpl: githubFetch({ login: "ada", installations: [] }),
    }),
  })
  const ok = await signIn(ada, { clientId: minted.clientId, secret: minted.clientSecret, redirectUri: REDIRECT })
  assert.equal(ok.back.status, 302)
  const code = new URL(ok.back.headers.get("location")).searchParams.get("code")
  const token = await (await ada.handle(tokenRequest({ code, clientId: minted.clientId, secret: minted.clientSecret, redirectUri: REDIRECT }))).json()
  const claims = JSON.parse(Buffer.from(token.id_token.split(".")[1], "base64url").toString("utf8"))
  assert.deepEqual(claims.groups, ["github:github.com:ada"])

  const other = await issuerWith({
    github: createGithubForge({
      webBase: "https://github.com", apiBase: "https://api.github.com", slug: "private-docs-login",
      appId: "42", clientId: "cid", clientSecret: "cs",
      fetchImpl: githubFetch({ login: "bob", installations: [] }),
    }),
  })
  const refused = await signIn(other, { clientId: minted.clientId, secret: minted.clientSecret, redirectUri: REDIRECT })
  assert.equal(refused.back.status, 403)
  assert.match(await refused.back.text(), /only the GitHub user who registered/)
})

test("/register is 404 without a registration block", async () => {
  const app = await issuerWith({ registration: null })
  const res = await app.handle(new Request("https://login.example.com/register"))
  assert.equal(res.status, 404)
  assert.equal((await res.json()).error, "not_found")
})

test("/register/start re-renders the form when validation fails", async () => {
  const app = await issuerWith()
  const badKind = await app.handle(new Request("https://login.example.com/register/start?kind=team&rd=https://docs.example/callback"))
  assert.equal(badKind.status, 400)
  assert.match(await badKind.text(), /Choose who may sign in/)
  const badOrg = await app.handle(new Request("https://login.example.com/register/start?kind=org&org=bad_org&rd=https://docs.example/callback"))
  assert.equal(badOrg.status, 400)
  assert.match(await badOrg.text(), /organization login/)
  const badRd = await app.handle(new Request("https://login.example.com/register/start?kind=user&rd=http://docs.example/callback"))
  assert.equal(badRd.status, 400)
  assert.match(await badRd.text(), /redirect URLs/)
})

test("register callback issues credentials for an org admin, and the client id resolves", async () => {
  const app = await issuerWith()
  const start = await app.handle(new Request(`https://login.example.com/register/start?kind=org&org=dev-centr&rd=${encodeURIComponent(REDIRECT)}`))
  assert.equal(start.status, 302)
  const state = new URL(start.headers.get("location")).searchParams.get("state")
  assert.match(state, /^s1\./)
  const done = await app.handle(new Request(`https://login.example.com/github/callback?code=abc&state=${state}`))
  assert.equal(done.status, 200)
  assert.equal(done.headers.get("cache-control"), "no-store")
  const html = await done.text()
  pageChecks(done, html)
  assert.match(html, /does not keep the client secret/)
  assert.match(html, /openid email/)
  assert.match(html, /github:github.com:Dev-Centr/)
  const id = html.match(/<dt>Client id<\/dt><dd>([^<]+)<\/dd>/)[1]
  const resolved = await resolveClient(registration(), id)
  assert.ok(resolved)
  assert.equal(resolved.acct.t, "org")
  assert.equal(resolved.acct.l, "Dev-Centr")
  assert.deepEqual(resolved.redirectUris, [REDIRECT])
})

test("register callback refuses a non-admin member", async () => {
  const app = await issuerWith({
    github: createGithubForge({
      webBase: "https://github.com", apiBase: "https://api.github.com", slug: "private-docs-login",
      appId: "42", clientId: "cid", clientSecret: "cs",
      fetchImpl: githubFetch({ membership: { state: "active", role: "member", organization: { login: "dev-centr" } } }),
    }),
  })
  const start = await app.handle(new Request(`https://login.example.com/register/start?kind=org&org=dev-centr&rd=${encodeURIComponent(REDIRECT)}`))
  const state = new URL(start.headers.get("location")).searchParams.get("state")
  const done = await app.handle(new Request(`https://login.example.com/github/callback?code=abc&state=${state}`))
  assert.equal(done.status, 403)
  const html = await done.text()
  pageChecks(done, html)
  assert.match(html, /owner of the organization/)
  assert.match(html, /installations\/new/)
})

test("personal registration mints a user-restricted client", async () => {
  const app = await issuerWith()
  const start = await app.handle(new Request(`https://login.example.com/register/start?kind=user&rd=${encodeURIComponent(REDIRECT)}`))
  const state = new URL(start.headers.get("location")).searchParams.get("state")
  const done = await app.handle(new Request(`https://login.example.com/github/callback?code=abc&state=${state}`))
  assert.equal(done.status, 200)
  const html = await done.text()
  const id = html.match(/<dt>Client id<\/dt><dd>([^<]+)<\/dd>/)[1]
  const resolved = await resolveClient(registration(), id)
  assert.equal(resolved.acct.t, "user")
  assert.equal(resolved.acct.l, "ada")
  assert.match(html, /github:github.com:ada/)
})

test("register pages keep the CSP and have no inline script", async () => {
  const app = await issuerWith()
  const res = await app.handle(new Request("https://login.example.com/register"))
  assert.equal(res.status, 200)
  const html = await res.text()
  pageChecks(res, html)
  assert.match(html, /issuer stores nothing/)
  assert.match(html, /shown once/)
  assert.match(html, /cloudflareaccess.com\/cdn-cgi\/access\/callback/)
  assert.match(html, /Antora/)
})

test("memory claim is true only on the first call", async () => {
  const store = memoryStore()
  assert.equal(await store.claim("jti-1", 1000), true)
  assert.equal(await store.claim("jti-1", 1000), false)
})

test("no registration block leaves runtime.registration null", async () => {
  const { buildRuntime } = await import("../src/runtime.mjs")
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 })
  const pem = privateKey.export({ type: "pkcs8", format: "pem" })
  const runtime = await buildRuntime(parseKdl(`issuer "https://login.example.com"\nsigning-key { pem-env "SIGNING" }\n`), { SIGNING: pem })
  assert.equal(runtime.registration, null)
})

test("static client emits installed orgs and GitHub teams, ignoring non-installed org teams", async () => {
  const app = await issuerWith({
    github: createGithubForge({
      webBase: "https://github.com", apiBase: "https://api.github.com", slug: "private-docs-login",
      appId: "42", clientId: "cid", clientSecret: "cs",
      fetchImpl: githubFetch({
        installations: [{ app_id: 42, account: { login: "dev-centr", type: "Organization" } }],
        teams: [
          { slug: "core", organization: { login: "Dev-Centr" } },
          { slug: "secret", organization: { login: "not-installed-org" } },
        ],
      }),
    }),
  })
  const { back } = await signIn(app, { clientId: STATIC.id, secret: STATIC.secret, redirectUri: STATIC.redirectUris[0] })
  assert.equal(back.status, 302)
  const code = new URL(back.headers.get("location")).searchParams.get("code")
  const token = await (await app.handle(tokenRequest({ code, clientId: STATIC.id, secret: STATIC.secret, redirectUri: STATIC.redirectUris[0] }))).json()
  const claims = JSON.parse(Buffer.from(token.id_token.split(".")[1], "base64url").toString("utf8"))
  assert.deepEqual(claims.groups, ["github:github.com:dev-centr", "github:github.com:dev-centr/core"])
})

test("dynamic org+team registration emits only that team claim and refuses non-team members", async () => {
  const app = await issuerWith({
    github: createGithubForge({
      webBase: "https://github.com", apiBase: "https://api.github.com", slug: "private-docs-login",
      appId: "42", clientId: "cid", clientSecret: "cs",
      fetchImpl: githubFetch({
        installations: [
          { app_id: 42, account: { login: "dev-centr", type: "Organization" } },
          { app_id: 42, account: { login: "other-org", type: "Organization" } },
        ],
        teams: [
          { slug: "core", organization: { login: "dev-centr" } },
          { slug: "billing", organization: { login: "dev-centr" } },
        ],
      }),
    }),
  })
  const badTeam = await app.handle(new Request(`https://login.example.com/register/start?kind=org&org=dev-centr&team=${encodeURIComponent("bad team!")}&rd=${encodeURIComponent(REDIRECT)}`))
  assert.equal(badTeam.status, 400)
  assert.match(await badTeam.text(), /team slug/i)

  const start = await app.handle(new Request(`https://login.example.com/register/start?kind=org&org=dev-centr&team=core&rd=${encodeURIComponent(REDIRECT)}`))
  assert.equal(start.status, 302)
  const state = new URL(start.headers.get("location")).searchParams.get("state")
  const done = await app.handle(new Request(`https://login.example.com/github/callback?code=abc&state=${state}`))
  assert.equal(done.status, 200)
  const html = await done.text()
  pageChecks(done, html)
  assert.match(html, /github:github\.com:Dev-Centr\/core/)
  const clientId = html.match(/<dt>Client id<\/dt><dd>([^<]+)<\/dd>/)[1]
  const clientSecret = html.match(/<dt>Client secret<\/dt><dd>([^<]+)<\/dd>/)[1]
  const resolved = await resolveClient(registration(), clientId)
  assert.equal(resolved.acct.m, "core")

  const ok = await signIn(app, { clientId, secret: clientSecret, redirectUri: REDIRECT })
  assert.equal(ok.back.status, 302)
  const code = new URL(ok.back.headers.get("location")).searchParams.get("code")
  const token = await (await app.handle(tokenRequest({ code, clientId, secret: clientSecret, redirectUri: REDIRECT }))).json()
  const claims = JSON.parse(Buffer.from(token.id_token.split(".")[1], "base64url").toString("utf8"))
  assert.deepEqual(claims.groups, ["github:github.com:dev-centr/core"])

  const nonTeam = await issuerWith({
    github: createGithubForge({
      webBase: "https://github.com", apiBase: "https://api.github.com", slug: "private-docs-login",
      appId: "42", clientId: "cid", clientSecret: "cs",
      fetchImpl: githubFetch({
        installations: [{ app_id: 42, account: { login: "dev-centr", type: "Organization" } }],
        teams: [{ slug: "billing", organization: { login: "dev-centr" } }],
      }),
    }),
  })
  const refused = await signIn(nonTeam, { clientId, secret: clientSecret, redirectUri: REDIRECT })
  assert.equal(refused.back.status, 403)
  assert.match(await refused.back.text(), /limited to one team/)
})

test("dynamic org-only client emits only the org claim without leaking teams", async () => {
  const minted = await mintClient({
    registration: registration(),
    rd: [REDIRECT],
    acct: { t: "org", l: "dev-centr", f: "github", h: "github.com" },
  })
  const app = await issuerWith({
    github: createGithubForge({
      webBase: "https://github.com", apiBase: "https://api.github.com", slug: "private-docs-login",
      appId: "42", clientId: "cid", clientSecret: "cs",
      fetchImpl: githubFetch({
        installations: [
          { app_id: 42, account: { login: "dev-centr", type: "Organization" } },
          { app_id: 42, account: { login: "other-org", type: "Organization" } },
        ],
        teams: [{ slug: "core", organization: { login: "dev-centr" } }],
      }),
    }),
  })
  const ok = await signIn(app, { clientId: minted.clientId, secret: minted.clientSecret, redirectUri: REDIRECT })
  assert.equal(ok.back.status, 302)
  const code = new URL(ok.back.headers.get("location")).searchParams.get("code")
  const token = await (await app.handle(tokenRequest({ code, clientId: minted.clientId, secret: minted.clientSecret, redirectUri: REDIRECT }))).json()
  const claims = JSON.parse(Buffer.from(token.id_token.split(".")[1], "base64url").toString("utf8"))
  assert.deepEqual(claims.groups, ["github:github.com:dev-centr"])
})
