// Small KDL 2 reader for this issuer's config. Strings, numbers, booleans, blocks, // and /* */ comments.

const NON_IDENT = new Set([
  " ", "\t", "\r", "\n", "\u000b", "\u000c", "\u0085", "\u00a0",
  "(", ")", "{", "}", "[", "]", "/", "\\", "\"", "#", ";", "=",
])

function isIdentChar(ch) {
  return ch != null && !NON_IDENT.has(ch) && !/\s/.test(ch)
}

function skipCommentBlock(src, i) {
  let depth = 1
  i += 2
  while (i < src.length && depth > 0) {
    if (src[i] === "/" && src[i + 1] === "*") { depth++; i += 2 }
    else if (src[i] === "*" && src[i + 1] === "/") { depth--; i += 2 }
    else i++
  }
  return i
}

function skipWs(src, i, allowNewlines) {
  while (i < src.length) {
    const ch = src[i]
    if (ch === "/" && src[i + 1] === "/") {
      while (i < src.length && src[i] !== "\n") i++
      continue
    }
    if (ch === "/" && src[i + 1] === "*") {
      i = skipCommentBlock(src, i)
      continue
    }
    if (ch === "\n" || ch === "\r") {
      if (!allowNewlines) break
      i++
      continue
    }
    if (/\s/.test(ch)) {
      i++
      continue
    }
    break
  }
  return i
}

function parseQuotedString(src, i) {
  i += 1
  let s = ""
  while (i < src.length && src[i] !== "\"") {
    if (src[i] === "\\") {
      i += 1
      const esc = src[i]
      if (esc === "n") s += "\n"
      else if (esc === "r") s += "\r"
      else if (esc === "t") s += "\t"
      else s += esc ?? ""
      i += 1
      continue
    }
    s += src[i]
    i += 1
  }
  if (src[i] !== "\"") throw new Error("Unclosed string in config")
  return { value: s, end: i + 1 }
}

function parseAtom(src, i) {
  if (src[i] === "(") {
    const close = src.indexOf(")", i + 1)
    if (close < 0) throw new Error("Unclosed type annotation in config")
    i = skipWs(src, close + 1, false)
  }
  if (src[i] === "\"") {
    const s = parseQuotedString(src, i)
    return { kind: "str", value: s.value, end: s.end }
  }
  if (src[i] === "#") {
    let hashes = 0
    let j = i
    while (src[j] === "#") { hashes += 1; j += 1 }
    if (src[j] === "\"") {
      const closing = "\"" + "#".repeat(hashes)
      j += 1
      const end = src.indexOf(closing, j)
      if (end < 0) throw new Error("Unclosed raw string in config")
      return { kind: "str", value: src.slice(j, end), end: end + closing.length }
    }
    const start = i + 1
    j = start
    while (j < src.length && isIdentChar(src[j])) j += 1
    const kw = src.slice(start, j)
    if (kw === "true") return { kind: "bool", value: true, end: j }
    if (kw === "false") return { kind: "bool", value: false, end: j }
    if (kw === "null") return { kind: "null", value: null, end: j }
    throw new Error(`Unknown keyword #${kw} in config`)
  }
  const start = i
  while (i < src.length && isIdentChar(src[i])) i += 1
  if (i === start) return null
  const word = src.slice(start, i)
  if (word === "true") return { kind: "bool", value: true, end: i }
  if (word === "false") return { kind: "bool", value: false, end: i }
  if (word === "null") return { kind: "null", value: null, end: i }
  if (/^[+-]?[0-9][0-9_]*(\.[0-9_]+)?([eE][+-]?[0-9_]+)?$/.test(word)) {
    const num = Number(word.replace(/_/g, ""))
    if (Number.isFinite(num)) return { kind: "num", value: num, end: i }
  }
  return { kind: "id", value: word, end: i }
}

function parseBlock(src, i, braced) {
  const obj = {}
  function add(key, value) {
    if (Object.prototype.hasOwnProperty.call(obj, key)) {
      if (!Array.isArray(obj[key])) obj[key] = [obj[key]]
      obj[key].push(value)
    } else {
      obj[key] = value
    }
  }
  while (i < src.length) {
    i = skipWs(src, i, true)
    if (i >= src.length) break
    if (src[i] === ";") { i += 1; continue }
    if (src[i] === "}") {
      if (!braced) throw new Error("Extra } in config")
      return { value: obj, next: i + 1 }
    }
    let slashdashed = false
    if (src[i] === "/" && src[i + 1] === "-") {
      slashdashed = true
      i = skipWs(src, i + 2, true)
    }
    const head = parseAtom(src, i)
    if (!head || (head.kind !== "id" && head.kind !== "str")) {
      throw new Error("Expected a config key")
    }
    const key = String(head.value)
    i = head.end

    const args = []
    let childObj = null
    let sawBlock = false
    while (true) {
      i = skipWs(src, i, false)
      if (i >= src.length) break
      const ch = src[i]
      if (ch === "\n" || ch === "\r" || ch === ";") {
        if (ch === ";") i += 1
        break
      }
      if (ch === "}") break
      if (ch === "{") {
        const inner = parseBlock(src, i + 1, true)
        childObj = inner.value
        i = inner.next
        sawBlock = true
        i = skipWs(src, i, false)
        if (src[i] === ";") i += 1
        break
      }
      const val = parseAtom(src, i)
      if (!val) throw new Error(`Bad value for ${key}`)
      args.push(val.value)
      i = val.end
    }
    if (slashdashed) continue
    if (sawBlock) add(key, childObj)
    else if (args.length === 1) add(key, args[0])
    else if (args.length > 1) add(key, args)
    else throw new Error(`Missing value for ${key}`)
  }
  if (braced) throw new Error("Unclosed block in config")
  return { value: obj, next: i }
}

export function parseKdl(text) {
  const src = String(text)
  const parsed = parseBlock(src, 0, false)
  const rest = skipWs(src, parsed.next, true)
  if (rest !== src.length) {
    throw new Error("Unexpected tokens after the config")
  }
  return parsed.value
}

export function asList(value) {
  if (value == null) return []
  return Array.isArray(value) ? value : [value]
}
