import type { StaffAccount } from './accounts'

const PHONE = 'jszs.phone'
const PASSWORD = 'jszs.password'
const REMEMBER = 'jszs.remember'
const AUTO = 'jszs.auto'
const SESSION = 'jszs.session'

export type LoginPrefs = {
  phone: string
  password: string
  remember: boolean
  auto: boolean
}

function readLocal(key: string) {
  try {
    return localStorage.getItem(key)
  } catch {
    return null
  }
}

function writeLocal(key: string, value: string) {
  try {
    localStorage.setItem(key, value)
  } catch {
    /* 无存储时仅本次页面有效 */
  }
}

function removeLocal(key: string) {
  try {
    localStorage.removeItem(key)
  } catch {
    /* ignore */
  }
}

export function loadPrefs(): LoginPrefs {
  const remember = readLocal(REMEMBER) === '1'
  const auto = readLocal(AUTO) === '1'
  if (!remember && !auto) {
    return { phone: '', password: '', remember: false, auto: false }
  }
  return {
    phone: readLocal(PHONE) ?? '',
    password: readLocal(PASSWORD) ?? '',
    remember: remember || auto,
    auto,
  }
}

export function readSession(): StaffAccount | null {
  try {
    const raw = sessionStorage.getItem(SESSION)
    if (!raw) return null
    const data = JSON.parse(raw) as { phone?: string; name?: string }
    if (!data.phone) return null
    return { phone: data.phone, name: data.name || '已登录' }
  } catch {
    return null
  }
}

export function saveLoginChoice(
  phone: string,
  password: string,
  remember: boolean,
  auto: boolean,
  name: string,
) {
  const keep = remember || auto
  if (keep) {
    writeLocal(PHONE, phone)
    writeLocal(PASSWORD, password)
    writeLocal(REMEMBER, '1')
  } else {
    removeLocal(PHONE)
    removeLocal(PASSWORD)
    writeLocal(REMEMBER, '0')
  }
  writeLocal(AUTO, auto ? '1' : '0')
  try {
    if (auto) sessionStorage.removeItem(SESSION)
    else sessionStorage.setItem(SESSION, JSON.stringify({ phone, name }))
  } catch {
    /* ignore */
  }
}

export function disableAutoLogin() {
  writeLocal(AUTO, '0')
  try {
    sessionStorage.removeItem(SESSION)
  } catch {
    /* ignore */
  }
}

export function maskPhone(phone: string) {
  const digits = phone.replace(/\D/g, '')
  if (digits.length < 7) return digits
  return `${digits.slice(0, 3)}****${digits.slice(-4)}`
}
