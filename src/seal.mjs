// AES-GCM blobs for authorize state, authorization codes, and access tokens when registration is on.
// The key is HKDF-SHA256 of a client key. A previous client key still opens items sealed before a rotation.
import { base64UrlToBytes, bytesToBase64Url } from "./codec.mjs"

const SALT = new TextEncoder().encode("private-docs-login")

async function aesKey(raw, version) {
  const ikm = await crypto.subtle.importKey("raw", raw, "HKDF", false, ["deriveKey"])
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: SALT,
      info: new TextEncoder().encode(`seal-v${version}`),
    },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  )
}

export async function deriveSealKeys(registration) {
  const keys = new Map()
  if (!registration || !registration.keys) return keys
  for (const [version, raw] of registration.keys) {
    keys.set(version, await aesKey(raw, version))
  }
  return keys
}

function concat(iv, cipher) {
  const out = new Uint8Array(iv.length + cipher.length)
  out.set(iv, 0)
  out.set(cipher, iv.length)
  return out
}

export async function seal(keys, version, payload) {
  const key = keys.get(version)
  if (!key) throw new Error("No seal key for the current client key version")
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const cipher = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    new TextEncoder().encode(JSON.stringify(payload)),
  ))
  return `s${version}.${bytesToBase64Url(concat(iv, cipher))}`
}

export async function open(keys, blob, typ, now) {
  const text = String(blob || "")
  const match = /^s([1-9]\d*)\.([A-Za-z0-9_-]+)$/.exec(text)
  if (!match) return null
  const version = Number(match[1])
  const key = keys.get(version)
  if (!key) return null
  let packed
  try {
    packed = base64UrlToBytes(match[2])
  } catch {
    return null
  }
  if (packed.length < 13) return null
  const iv = packed.slice(0, 12)
  const cipher = packed.slice(12)
  let plain
  try {
    plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, cipher)
  } catch {
    return null
  }
  let payload
  try {
    payload = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plain))
  } catch {
    return null
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return null
  if (payload.typ !== typ) return null
  if (typeof payload.exp !== "number" || payload.exp < now) return null
  return payload
}
