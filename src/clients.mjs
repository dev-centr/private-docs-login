// Self-describing relying-party credentials. The issuer stores nothing about a registered site:
// the client id carries the redirect URLs and the account restriction, and the secret is an HMAC
// of that id under the current client key (or a previous key after a rotation).
import { base64UrlToBytes, bytesToBase64Url } from "./codec.mjs"

const MAX_CLIENT_ID = 4096
const MAX_REDIRECTS = 10
const MAX_REDIRECT_LEN = 2048
const ORG_LOGIN = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/
const TEAM_SLUG = /^[A-Za-z0-9](?:[A-Za-z0-9_-]{0,99})$/

export function orgLoginOk(login) {
  return ORG_LOGIN.test(String(login || ""))
}

export function teamSlugOk(slug) {
  return TEAM_SLUG.test(String(slug || ""))
}

export function validateRedirectUri(value) {
  const text = String(value || "")
  if (!text || text.length > MAX_REDIRECT_LEN) return null
  let url
  try {
    url = new URL(text)
  } catch {
    return null
  }
  if (url.hash) return null
  if (url.username || url.password) return null
  const local = url.hostname === "localhost" || url.hostname === "127.0.0.1"
  if (url.protocol === "https:") return text
  if (url.protocol === "http:" && local) return text
  return null
}

export function validateRedirectList(values) {
  const list = Array.isArray(values) ? values : []
  if (list.length < 1 || list.length > MAX_REDIRECTS) return null
  const out = []
  for (const item of list) {
    const ok = validateRedirectUri(item)
    if (!ok) return null
    out.push(ok)
  }
  return out
}

function parseAcct(acct) {
  if (acct == null) return undefined
  if (!acct || typeof acct !== "object" || Array.isArray(acct)) return null
  if (acct.t !== "org" && acct.t !== "user") return null
  if (typeof acct.l !== "string" || !acct.l) return null
  if (acct.f !== "github" || acct.h !== "github.com") return null
  if (acct.t === "org" && !orgLoginOk(acct.l)) return null
  if (acct.m != null) {
    if (acct.t !== "org" || typeof acct.m !== "string" || !teamSlugOk(acct.m)) return null
    return { t: acct.t, l: acct.l, m: acct.m, f: "github", h: "github.com" }
  }
  return { t: acct.t, l: acct.l, f: "github", h: "github.com" }
}

function parseClientId(clientId) {
  const id = String(clientId || "")
  if (!id || id.length > MAX_CLIENT_ID) return null
  const match = /^v([1-9]\d*)\.([A-Za-z0-9_-]+)$/.exec(id)
  if (!match) return null
  const version = Number(match[1])
  let json
  try {
    const bytes = base64UrlToBytes(match[2])
    json = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes))
  } catch {
    return null
  }
  if (!json || typeof json !== "object" || Array.isArray(json)) return null
  const keys = Object.keys(json)
  if (keys.some((key) => key !== "rd" && key !== "acct" && key !== "iat")) return null
  const rd = validateRedirectList(json.rd)
  if (!rd) return null
  if (!Number.isInteger(json.iat) || json.iat < 0) return null
  const acct = parseAcct(json.acct)
  if (json.acct != null && !acct) return null
  return { version, rd, acct, iat: json.iat }
}

async function hmacSecret(keyBytes, clientId) {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"])
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(clientId)))
  return bytesToBase64Url(sig)
}

export async function sha256Hex(text) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(text))))
  let hex = ""
  for (let i = 0; i < digest.length; i += 1) hex += digest[i].toString(16).padStart(2, "0")
  return hex
}

export async function mintClient({ registration, rd, acct, now }) {
  if (!registration || !registration.keys || !registration.keys.has(registration.currentVersion)) {
    throw new Error("Registration is not configured")
  }
  const redirects = validateRedirectList(rd)
  if (!redirects) throw new Error("Redirect URLs are not valid")
  const restriction = parseAcct(acct)
  if (acct != null && !restriction) throw new Error("Account restriction is not valid")
  const issued = typeof now === "function" ? now() : (now || Date.now())
  const payload = { rd: redirects, iat: Math.floor(issued / 1000) }
  if (restriction) payload.acct = restriction
  const version = registration.currentVersion
  const clientId = `v${version}.${bytesToBase64Url(new TextEncoder().encode(JSON.stringify(payload)))}`
  if (clientId.length > MAX_CLIENT_ID) throw new Error("Client id is too long")
  const clientSecret = await hmacSecret(registration.keys.get(version), clientId)
  return { clientId, clientSecret }
}

export async function resolveClient(registration, clientId) {
  if (!registration || !registration.keys) return null
  const parsed = parseClientId(clientId)
  if (!parsed) return null
  const keyBytes = registration.keys.get(parsed.version)
  if (!keyBytes) return null
  if (registration.revoked && registration.revoked.has(await sha256Hex(clientId))) return null
  return {
    id: clientId,
    redirectUris: parsed.rd,
    acct: parsed.acct,
    dynamic: true,
    expectedSecret: () => hmacSecret(keyBytes, clientId),
  }
}
