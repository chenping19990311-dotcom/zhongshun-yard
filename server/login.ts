import 'server-only'
import { STAFF } from '../src/accounts'

export type LoginSuccess = {
  ok: true
  phone: string
  name: string
}

export type LoginFailure = {
  ok: false
  status: number
  error: string
}

function staffPassword() {
  return process.env.STAFF_PASSWORD?.trim() ?? ''
}

async function sameSecret(input: string, expected: string) {
  const encoder = new TextEncoder()
  const [left, right] = await Promise.all([
    crypto.subtle.digest('SHA-256', encoder.encode(input)),
    crypto.subtle.digest('SHA-256', encoder.encode(expected)),
  ])
  const a = new Uint8Array(left)
  const b = new Uint8Array(right)
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!
  return diff === 0
}

export async function authenticate(phoneRaw: unknown, passwordRaw: unknown): Promise<LoginSuccess | LoginFailure> {
  const expected = staffPassword()
  const phone = String(phoneRaw ?? '').replace(/\D/g, '')
  const password = String(passwordRaw ?? '')

  if (!expected) {
    return { ok: false, status: 503, error: '正式密码尚未配置' }
  }
  if (!/^1\d{10}$/.test(phone)) {
    return { ok: false, status: 400, error: '请输入 11 位手机号' }
  }
  if (!password || password.length > 200) {
    return { ok: false, status: 400, error: '请输入密码' }
  }

  const phoneOk = phone === STAFF.phone
  const passwordOk = await sameSecret(password, expected)
  if (!phoneOk || !passwordOk) {
    return { ok: false, status: 401, error: '手机号或密码不正确' }
  }
  return { ok: true, phone, name: STAFF.name }
}
