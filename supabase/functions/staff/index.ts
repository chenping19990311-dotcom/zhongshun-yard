const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json",
}

const PBKDF2_ITERATIONS = 100000
const TOKEN_MS = 30 * 24 * 60 * 60 * 1000
const LOCK_AFTER = 8
const LOCK_MS = 15 * 60 * 1000

function json(status: number, body: Record<string, unknown>) {
  return new Response(JSON.stringify(body), { status, headers: corsHeaders })
}

function restConfig() {
  const url = Deno.env.get("SUPABASE_URL") || ""
  const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || ""
  const secret = Deno.env.get("STAFF_TOKEN_SECRET") || ""
  return { url, key, secret }
}

async function rest(path: string, init: RequestInit = {}) {
  const { url, key } = restConfig()
  const headers = new Headers(init.headers)
  headers.set("apikey", key)
  headers.set("Authorization", `Bearer ${key}`)
  if (init.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json")
  const response = await fetch(`${url}/rest/v1/${path}`, { ...init, headers })
  const text = await response.text()
  const data = text ? JSON.parse(text) : null
  if (!response.ok) {
    const message = data?.message || data?.error || response.statusText
    throw new Error(message)
  }
  return data
}

function digits(value: unknown) {
  return String(value || "").replace(/\D/g, "")
}

function validPhone(phone: string) {
  return /^1\d{10}$/.test(phone)
}

function bytesToHex(bytes: Uint8Array) {
  return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("")
}

function hexToBytes(hex: string) {
  const bytes = new Uint8Array(hex.length / 2)
  for (let i = 0; i < bytes.length; i++) bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  return bytes
}

function b64url(bytes: Uint8Array) {
  let text = btoa(String.fromCharCode(...bytes))
  return text.replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "")
}

function b64urlDecode(text: string) {
  const padded = text.replaceAll("-", "+").replaceAll("_", "/") + "===".slice((text.length + 3) % 4)
  const raw = atob(padded)
  return Uint8Array.from(raw, (char) => char.charCodeAt(0))
}

function timingEqual(left: string, right: string) {
  const a = new TextEncoder().encode(left)
  const b = new TextEncoder().encode(right)
  const length = Math.max(a.length, b.length)
  let diff = a.length === b.length ? 0 : 1
  for (let i = 0; i < length; i++) diff |= (a[i] || 0) ^ (b[i] || 0)
  return diff === 0
}

async function sha256(text: string) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text))
  return bytesToHex(new Uint8Array(buf))
}

async function pbkdf2(password: string, salt: Uint8Array, iterations: number) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"])
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations, hash: "SHA-256" }, key, 256)
  return bytesToHex(new Uint8Array(bits))
}

async function hashPassword(password: string) {
  const salt = crypto.getRandomValues(new Uint8Array(16))
  const hash = await pbkdf2(password, salt, PBKDF2_ITERATIONS)
  return `pbkdf2:${PBKDF2_ITERATIONS}:${bytesToHex(salt)}:${hash}`
}

async function passwordOk(password: string, stored: string) {
  if (stored.startsWith("sha256:")) {
    const digest = await sha256(password)
    return timingEqual(digest, stored.slice("sha256:".length))
  }
  const parts = stored.split(":")
  if (parts[0] !== "pbkdf2" || parts.length !== 4) return false
  const iterations = Number(parts[1])
  if (!Number.isFinite(iterations) || iterations < 1) return false
  const digest = await pbkdf2(password, hexToBytes(parts[2]), iterations)
  return timingEqual(digest, parts[3])
}

async function hmac(secret: string, text: string) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"])
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(text))
  return b64url(new Uint8Array(sig))
}

async function issueToken(phone: string) {
  const payload = b64url(new TextEncoder().encode(JSON.stringify({ phone, exp: Date.now() + TOKEN_MS })))
  const sig = await hmac(restConfig().secret, payload)
  return `${payload}.${sig}`
}

async function readToken(token: unknown) {
  if (typeof token !== "string" || token.length > 2000) return null
  const dot = token.indexOf(".")
  if (dot <= 0) return null
  const payload = token.slice(0, dot)
  const sig = token.slice(dot + 1)
  const expected = await hmac(restConfig().secret, payload)
  if (!timingEqual(sig, expected)) return null
  try {
    const data = JSON.parse(new TextDecoder().decode(b64urlDecode(payload)))
    if (!data || typeof data.phone !== "string" || typeof data.exp !== "number") return null
    if (data.exp < Date.now()) return null
    return data.phone as string
  } catch {
    return null
  }
}

async function findStaff(phone: string) {
  const rows = await rest(`staff?phone=eq.${encodeURIComponent(phone)}&select=phone,name,password_hash,role&limit=1`)
  return Array.isArray(rows) && rows[0] ? rows[0] : null
}

async function requireAdmin(token: unknown) {
  const phone = await readToken(token)
  if (!phone) return null
  const staff = await findStaff(phone)
  if (!staff || staff.role !== "admin") return null
  return staff
}

async function locked(phone: string) {
  const rows = await rest(`staff_lock?phone=eq.${encodeURIComponent(phone)}&select=failures,locked_until&limit=1`)
  const row = Array.isArray(rows) ? rows[0] : null
  if (!row?.locked_until) return false
  return Date.parse(row.locked_until) > Date.now()
}

async function noteFailure(phone: string) {
  const rows = await rest(`staff_lock?phone=eq.${encodeURIComponent(phone)}&select=failures,locked_until&limit=1`)
  const row = Array.isArray(rows) ? rows[0] : null
  const expired = row?.locked_until && Date.parse(row.locked_until) <= Date.now()
  const failures = (expired ? 0 : Number(row?.failures || 0)) + 1
  const lockedUntil = failures >= LOCK_AFTER ? new Date(Date.now() + LOCK_MS).toISOString() : null
  await rest("staff_lock", {
    method: "POST",
    headers: { Prefer: "resolution=merge-duplicates,return=minimal" },
    body: JSON.stringify({ phone, failures, locked_until: lockedUntil }),
  })
}

async function clearFailures(phone: string) {
  await rest(`staff_lock?phone=eq.${encodeURIComponent(phone)}`, { method: "DELETE" })
}

function initialPassword() {
  const letters = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz"
  const digits = "23456789"
  const all = letters + digits
  const bytes = crypto.getRandomValues(new Uint8Array(8))
  const chars = [...bytes].map((byte, index) => {
    if (index === 0) return letters[byte % letters.length]
    if (index === 1) return digits[byte % digits.length]
    return all[byte % all.length]
  })
  return chars.join("")
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders })
  if (req.method !== "POST") return json(405, { error: "登录服务暂时连不上，请稍后再试" })
  const { url, key, secret } = restConfig()
  if (!url || !key || !secret) return json(500, { error: "登录服务暂时连不上，请稍后再试" })

  let body: Record<string, unknown>
  try {
    const text = await req.text()
    if (text.length > 250000) return json(400, { error: "报价内容不要超过 2 万字" })
    body = JSON.parse(text)
  } catch {
    return json(400, { error: "请输入手机号" })
  }

  try {
    if (body.action === "login") {
      const phone = digits(body.phone)
      const password = String(body.password || "")
      if (!phone) return json(400, { error: "请输入手机号" })
      if (!validPhone(phone)) return json(400, { error: "请输入 11 位手机号" })
      if (!password) return json(400, { error: "请输入密码" })
      if (await locked(phone)) return json(429, { error: "尝试次数过多，请稍后再试" })
      const staff = await findStaff(phone)
      const ok = staff ? await passwordOk(password, staff.password_hash) : false
      if (!staff || !ok) {
        if (staff) await noteFailure(phone)
        return json(401, { error: "手机号或密码不正确" })
      }
      await clearFailures(phone)
      return json(200, { token: await issueToken(phone), name: staff.name, phone: staff.phone, role: staff.role })
    }

    if (body.action === "session") {
      const phone = await readToken(body.token)
      if (!phone) return json(401, { error: "自动登录未通过，请重新输入" })
      const staff = await findStaff(phone)
      if (!staff) return json(401, { error: "自动登录未通过，请重新输入" })
      return json(200, { token: await issueToken(phone), name: staff.name, phone: staff.phone, role: staff.role })
    }

    if (body.action === "password") {
      const phone = await readToken(body.token)
      if (!phone) return json(401, { error: "请重新登录后再改密码" })
      const current = String(body.current || "")
      const next = String(body.next || "")
      if (!current) return json(400, { error: "请输入当前密码" })
      if (next.length < 8) return json(400, { error: "新密码至少 8 位" })
      if (next.length > 64) return json(400, { error: "新密码不要超过 64 位" })
      if (next === current) return json(400, { error: "新密码要和当前密码不同" })
      const staff = await findStaff(phone)
      if (!staff || !(await passwordOk(current, staff.password_hash))) return json(401, { error: "当前密码不正确" })
      await rest(`staff?phone=eq.${encodeURIComponent(phone)}`, {
        method: "PATCH",
        headers: { Prefer: "return=minimal" },
        body: JSON.stringify({ password_hash: await hashPassword(next) }),
      })
      await clearFailures(phone)
      return json(200, { ok: true })
    }

    if (body.action === "quotes" || body.action === "quote-add" || body.action === "quote-delete") {
      const phone = await readToken(body.token)
      const staff = phone ? await findStaff(phone) : null
      if (!staff) return json(401, { error: "请重新登录后再查看预算报价" })

      if (body.action === "quotes") {
        const rows = await rest("budget_quotes?select=id,name,content,total,author_name,author_phone,created_at&order=created_at.desc")
        return json(200, { quotes: Array.isArray(rows) ? rows : [] })
      }

      if (body.action === "quote-add") {
        const name = String(body.name || "").trim()
        const content = String(body.content || "").trim()
        if (!name) return json(400, { error: "请输入工程名称" })
        if (name.length > 80) return json(400, { error: "工程名称不要超过 80 个字" })
        if (!content) return json(400, { error: "请贴上报价内容" })
        if (content.length > 20000) return json(400, { error: "报价内容不要超过 2 万字" })
        let total: number | null = null
        const rawTotal = String(body.total ?? "").trim()
        if (rawTotal) {
          const amount = Number(rawTotal.replace(/,/g, ""))
          if (!Number.isFinite(amount) || amount < 0) return json(400, { error: "含税总价请填数字" })
          total = Math.round(amount * 100) / 100
        }
        await rest("budget_quotes", {
          method: "POST",
          headers: { Prefer: "return=minimal" },
          body: JSON.stringify({
            name,
            content,
            total,
            author_phone: staff.phone,
            author_name: staff.name,
          }),
        })
        return json(200, { ok: true })
      }

      const id = String(body.id || "")
      if (!/^[0-9a-f-]{36}$/i.test(id)) return json(400, { error: "没有这份报价" })
      const rows = await rest(`budget_quotes?id=eq.${encodeURIComponent(id)}&select=id,author_phone&limit=1`)
      const quote = Array.isArray(rows) ? rows[0] : null
      if (!quote) return json(404, { error: "没有这份报价" })
      if (staff.role !== "admin" && quote.author_phone !== staff.phone) return json(403, { error: "只能删除自己发布的报价" })
      await rest(`budget_quotes?id=eq.${encodeURIComponent(id)}`, { method: "DELETE" })
      return json(200, { ok: true })
    }

    if (body.action === "list" || body.action === "add" || body.action === "delete") {
      const admin = await requireAdmin(body.token)
      if (!admin) return json(403, { error: "只有管理员可以管理人员" })

      if (body.action === "list") {
        const rows = await rest("staff?select=phone,name,role,created_at&order=created_at.asc")
        const people = (Array.isArray(rows) ? rows : []).map((row) => ({ phone: row.phone, name: row.name, role: row.role }))
        return json(200, { people })
      }

      if (body.action === "add") {
        const phone = digits(body.phone)
        const name = String(body.name || "").trim()
        if (!name) return json(400, { error: "请输入姓名" })
        if (name.length > 20) return json(400, { error: "姓名不要超过 20 个字" })
        if (!validPhone(phone)) return json(400, { error: "请输入 11 位手机号" })
        if (await findStaff(phone)) return json(409, { error: "这个手机号已经添加过" })
        const password = initialPassword()
        await rest("staff", {
          method: "POST",
          headers: { Prefer: "return=minimal" },
          body: JSON.stringify({ phone, name, password_hash: await hashPassword(password), role: "staff" }),
        })
        return json(200, { phone, name, password })
      }

      const phone = digits(body.phone)
      const staff = await findStaff(phone)
      if (!staff) return json(404, { error: "没有这个人员" })
      if (staff.role === "admin") return json(400, { error: "不能删除管理员" })
      await rest(`staff?phone=eq.${encodeURIComponent(phone)}&role=eq.staff`, { method: "DELETE" })
      await clearFailures(phone)
      return json(200, { ok: true })
    }

    return json(400, { error: "登录服务暂时连不上，请稍后再试" })
  } catch (error) {
    console.error(error instanceof Error ? error.message : "unknown")
    return json(500, { error: "登录服务暂时连不上，请稍后再试" })
  }
})
