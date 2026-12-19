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

const APPROVAL_AUTHORIZERS = ["丁茜", "刘明和"]
const ACCESS_MS = 48 * 60 * 60 * 1000

function isAuthorizer(staff: { name?: string }) {
  return APPROVAL_AUTHORIZERS.includes(String(staff.name || "").trim())
}

async function approvalGrant(phone: string) {
  const now = encodeURIComponent(new Date().toISOString())
  const rows = await rest(`section_access?section=eq.approval&phone=eq.${encodeURIComponent(phone)}&status=eq.approved&expires_at=gt.${now}&select=id,expires_at&order=expires_at.desc&limit=1`)
  return Array.isArray(rows) && rows[0] ? rows[0] : null
}

async function approvalAllowed(staff: { phone: string; name?: string; role?: string }) {
  if (staff.role === "admin" || isAuthorizer(staff)) return true
  return !!(await approvalGrant(staff.phone))
}

async function latestAccess(phone: string) {
  const rows = await rest(`section_access?section=eq.approval&phone=eq.${encodeURIComponent(phone)}&select=id,status,expires_at,requested_at&order=requested_at.desc&limit=1`)
  return Array.isArray(rows) && rows[0] ? rows[0] : null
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

const WORK_SECTIONS = ["contract", "estimate", "construction", "finance", "approval"]
const ESTIMATE_GROUPS = ["tender-doc", "bid-doc", "bid-price", "output", "settle-doc", "settle-price"]
const FILE_SECTIONS = ["construction", "finance", "approval"]
const MAX_FILE = 20 * 1024 * 1024

function isUuid(value: string) {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)
}

function encodePath(path: string) {
  return path.split("/").map(encodeURIComponent).join("/")
}

async function findNode(id: string) {
  const rows = await rest(`work_nodes?id=eq.${encodeURIComponent(id)}&select=id,section,kind,parent_id,name,group_key,owner_phone,owner_name,file_type,file_size,storage_path&limit=1`)
  return Array.isArray(rows) && rows[0] ? rows[0] : null
}

async function childrenOf(id: string) {
  const rows = await rest(`work_nodes?parent_id=eq.${encodeURIComponent(id)}&select=id,owner_phone,kind,storage_path`)
  return Array.isArray(rows) ? rows : []
}

async function collectTree(id: string) {
  const all: Array<{ id: string; owner_phone: string; kind: string; storage_path: string | null }> = []
  const queue = [id]
  while (queue.length) {
    const current = queue.shift() as string
    const kids = await childrenOf(current)
    for (const kid of kids) {
      all.push(kid)
      queue.push(kid.id)
    }
  }
  return all
}

async function removeStorage(path: string) {
  const { url, key } = restConfig()
  await fetch(`${url}/storage/v1/object/work-files/${encodePath(path)}`, {
    method: "DELETE",
    headers: { apikey: key, Authorization: `Bearer ${key}` },
  })
}

async function signUpload(path: string) {
  const { url, key } = restConfig()
  const response = await fetch(`${url}/storage/v1/object/upload/sign/work-files/${encodePath(path)}`, {
    method: "POST",
    headers: {
      apikey: key,
      Authorization: `Bearer ${key}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({}),
  })
  const data = await response.json().catch(() => ({}))
  if (!response.ok) throw new Error(data?.message || data?.error || "sign failed")
  const relative = String(data.url || data.signedUrl || data.signedURL || "")
  if (!relative) throw new Error("sign missing")
  const uploadUrl = relative.startsWith("http") ? relative : `${url}/storage/v1${relative.startsWith("/") ? "" : "/"}${relative}`
  return { uploadUrl, token: typeof data.token === "string" ? data.token : "" }
}

async function signDownload(path: string) {
  const { url, key } = restConfig()
  const response = await fetch(`${url}/storage/v1/object/sign/work-files/${encodePath(path)}`, {
    method: "POST",
    headers: {
      apikey: key,
      Authorization: `Bearer ${key}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ expiresIn: 180 }),
  })
  const data = await response.json().catch(() => ({}))
  if (!response.ok) throw new Error(data?.message || data?.error || "sign failed")
  const relative = String(data.signedURL || data.signedUrl || data.url || "")
  if (!relative) throw new Error("sign missing")
  return relative.startsWith("http") ? relative : `${url}/storage/v1${relative.startsWith("/") ? "" : "/"}${relative}`
}

async function insertNode(row: Record<string, unknown>) {
  const rows = await rest("work_nodes", {
    method: "POST",
    headers: { Prefer: "return=representation" },
    body: JSON.stringify(row),
  })
  return Array.isArray(rows) ? rows[0] : rows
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

    if (body.action === "access-status" || body.action === "access-request" || body.action === "access-pending" || body.action === "access-decide") {
      const phone = await readToken(body.token)
      const staff = phone ? await findStaff(phone) : null
      if (!staff) return json(401, { error: "请重新登录后再操作" })

      if (body.action === "access-status") {
        const privileged = staff.role === "admin" || isAuthorizer(staff)
        const grant = privileged ? null : await approvalGrant(staff.phone)
        const latest = privileged ? null : await latestAccess(staff.phone)
        return json(200, {
          allowed: privileged || !!grant,
          authorizer: isAuthorizer(staff),
          pending: latest?.status === "pending",
          denied: latest?.status === "denied",
          expiresAt: grant?.expires_at || "",
        })
      }

      if (body.action === "access-request") {
        if (await approvalAllowed(staff)) return json(200, { allowed: true, pending: false })
        const latest = await latestAccess(staff.phone)
        if (latest?.status === "pending") return json(200, { allowed: false, pending: true })
        await rest("section_access", {
          method: "POST",
          headers: { Prefer: "return=minimal" },
          body: JSON.stringify({
            section: "approval",
            phone: staff.phone,
            name: staff.name,
            status: "pending",
          }),
        })
        return json(200, { allowed: false, pending: true })
      }

      if (!isAuthorizer(staff)) return json(403, { error: "只有丁茜或刘明和可以授权" })

      if (body.action === "access-pending") {
        const rows = await rest("section_access?section=eq.approval&status=eq.pending&select=id,name,phone,requested_at&order=requested_at.asc")
        const requests = (Array.isArray(rows) ? rows : []).map((row) => ({
          id: row.id,
          name: row.name,
          phone: row.phone,
          requestedAt: row.requested_at,
        }))
        return json(200, { requests })
      }

      const id = String(body.id || "")
      const decision = String(body.decision || "")
      if (!isUuid(id)) return json(400, { error: "没有这条申请" })
      if (decision !== "approve" && decision !== "deny") return json(400, { error: "请选择同意或不同意" })
      const rows = await rest(`section_access?id=eq.${encodeURIComponent(id)}&select=id,status&limit=1`)
      const request = Array.isArray(rows) ? rows[0] : null
      if (!request || request.status !== "pending") return json(404, { error: "没有这条申请" })
      const decidedAt = new Date()
      await rest(`section_access?id=eq.${encodeURIComponent(id)}`, {
        method: "PATCH",
        headers: { Prefer: "return=minimal" },
        body: JSON.stringify({
          status: decision === "approve" ? "approved" : "denied",
          decided_at: decidedAt.toISOString(),
          decided_by_phone: staff.phone,
          decided_by_name: staff.name,
          expires_at: decision === "approve" ? new Date(decidedAt.getTime() + ACCESS_MS).toISOString() : null,
        }),
      })
      return json(200, { ok: true })
    }

    if (body.action === "work-list" || body.action === "work-add" || body.action === "work-file" || body.action === "work-open" || body.action === "work-delete") {
      const phone = await readToken(body.token)
      const staff = phone ? await findStaff(phone) : null
      if (!staff) return json(401, { error: "请重新登录后再操作" })

      if (body.action === "work-list") {
        const section = String(body.section || "")
        if (!WORK_SECTIONS.includes(section)) return json(400, { error: "没有这个板块" })
        if (section === "approval" && !(await approvalAllowed(staff))) return json(403, { error: "需要丁茜或刘明和授权后才能查看", needAccess: true })
        const rows = await rest(`work_nodes?section=eq.${encodeURIComponent(section)}&select=id,section,kind,parent_id,name,group_key,owner_phone,owner_name,file_type,file_size,created_at&order=created_at.asc`)
        return json(200, { nodes: Array.isArray(rows) ? rows : [] })
      }

      if (body.action === "work-add") {
        const section = String(body.section || "")
        const kind = String(body.kind || "")
        const name = String(body.name || "").trim()
        if (!name) return json(400, { error: kind === "page" ? "请输入合同页名称" : "请输入名称" })
        if (name.length > 80) return json(400, { error: "名称不要超过 80 个字" })
        if (kind === "project" && (section === "contract" || section === "estimate")) {
          const row = await insertNode({
            section,
            kind: "project",
            parent_id: null,
            name,
            owner_phone: staff.phone,
            owner_name: staff.name,
          })
          return json(200, { id: row.id })
        }
        if (kind === "page" && section === "contract") {
          const parentId = String(body.parentId || "")
          if (!isUuid(parentId)) return json(400, { error: "没有这个工程" })
          const parent = await findNode(parentId)
          if (!parent || parent.section !== "contract" || parent.kind !== "project") return json(404, { error: "没有这个工程" })
          const row = await insertNode({
            section: "contract",
            kind: "page",
            parent_id: parent.id,
            name,
            owner_phone: staff.phone,
            owner_name: staff.name,
          })
          return json(200, { id: row.id })
        }
        return json(400, { error: "不能这样添加" })
      }

      if (body.action === "work-file") {
        const section = String(body.section || "")
        const name = String(body.name || "").trim()
        const type = String(body.type || "").slice(0, 120)
        const size = Number(body.size)
        const group = String(body.group || "")
        if (!WORK_SECTIONS.includes(section)) return json(400, { error: "没有这个板块" })
        if (section === "approval" && !(await approvalAllowed(staff))) return json(403, { error: "需要丁茜或刘明和授权后才能查看", needAccess: true })
        if (!name) return json(400, { error: "文件没有名称" })
        if (name.length > 180) return json(400, { error: "文件名不要超过 180 个字" })
        if (!Number.isFinite(size) || size < 0) return json(400, { error: "文件大小不正确" })
        if (size > MAX_FILE) return json(400, { error: "单个文件不能超过 20MB" })
        let parentId: string | null = null
        if (section === "contract") {
          parentId = String(body.parentId || "")
          if (!isUuid(parentId)) return json(400, { error: "没有这份合同页" })
          const parent = await findNode(parentId)
          if (!parent || parent.section !== "contract" || parent.kind !== "page") return json(404, { error: "没有这份合同页" })
          if (group !== "main" && group !== "sub") return json(400, { error: "附件要放在主合同或分包合同里" })
        } else if (section === "estimate") {
          parentId = String(body.parentId || "")
          if (!isUuid(parentId)) return json(400, { error: "没有这个项目" })
          const parent = await findNode(parentId)
          if (!parent || parent.section !== "estimate" || parent.kind !== "project") return json(404, { error: "没有这个项目" })
          if (!ESTIMATE_GROUPS.includes(group)) return json(400, { error: "附件要放在对应的分类里" })
        } else if (!FILE_SECTIONS.includes(section)) {
          return json(400, { error: "不能这样添加" })
        }
        const id = crypto.randomUUID()
        const storagePath = `${section}/${id}`
        await insertNode({
          id,
          section,
          kind: "file",
          parent_id: parentId,
          name,
          group_key: group || null,
          owner_phone: staff.phone,
          owner_name: staff.name,
          file_type: type,
          file_size: Math.round(size),
          storage_path: storagePath,
        })
        try {
          const signed = await signUpload(storagePath)
          return json(200, { id, uploadUrl: signed.uploadUrl, token: signed.token })
        } catch (error) {
          await rest(`work_nodes?id=eq.${encodeURIComponent(id)}`, { method: "DELETE" })
          throw error
        }
      }

      if (body.action === "work-open") {
        const id = String(body.id || "")
        if (!isUuid(id)) return json(400, { error: "没有这个文件" })
        const node = await findNode(id)
        if (!node || node.kind !== "file" || !node.storage_path) return json(404, { error: "没有这个文件" })
        if (node.section === "approval" && !(await approvalAllowed(staff))) return json(403, { error: "需要丁茜或刘明和授权后才能查看", needAccess: true })
        const signedUrl = await signDownload(node.storage_path)
        return json(200, { url: signedUrl, name: node.name, type: node.file_type || "" })
      }

      const id = String(body.id || "")
      if (!isUuid(id)) return json(400, { error: "没有这项内容" })
      const node = await findNode(id)
      if (!node) return json(404, { error: "没有这项内容" })
      if (node.section === "approval" && !(await approvalAllowed(staff))) return json(403, { error: "需要丁茜或刘明和授权后才能查看", needAccess: true })
      if (staff.role !== "admin" && node.owner_phone !== staff.phone) return json(403, { error: "只能删除自己添加的内容" })
      const tree = await collectTree(id)
      if (staff.role !== "admin" && tree.some((item) => item.owner_phone !== staff.phone)) {
        return json(403, { error: "下面有别人添加的内容，不能删除" })
      }
      for (const item of [...tree].reverse()) {
        if (item.storage_path) await removeStorage(item.storage_path)
        await rest(`work_nodes?id=eq.${encodeURIComponent(item.id)}`, { method: "DELETE" })
      }
      if (node.storage_path) await removeStorage(node.storage_path)
      await rest(`work_nodes?id=eq.${encodeURIComponent(id)}`, { method: "DELETE" })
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
