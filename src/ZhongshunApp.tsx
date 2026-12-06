'use client'

import { useEffect, useRef, useState } from 'react'
import type { FormEvent } from 'react'
import type { StaffAccount } from './accounts'
import { disableAutoLogin, loadPrefs, maskPhone, readSession, saveLoginChoice } from './auth'

type Phase = 'login' | 'home'

function Mark() {
  return (
    <svg className="zs-mark" viewBox="0 0 64 64" aria-hidden="true">
      <rect x="2" y="2" width="60" height="60" rx="16" fill="none" stroke="currentColor" strokeWidth="2" />
      <path d="M32 50 V18" stroke="currentColor" strokeWidth="2" fill="none" />
      <path d="M32 42 C22 37 16 30 14 20 C24 23 29 31 32 42Z" fill="currentColor" />
      <path d="M32 34 C42 29 49 22 52 14 C41 17 35 25 32 34Z" fill="currentColor" />
    </svg>
  )
}

export function ZhongshunApp() {
  const [phase, setPhase] = useState<Phase>('login')
  const [account, setAccount] = useState<StaffAccount | null>(null)
  const [phone, setPhone] = useState('')
  const [password, setPassword] = useState('')
  const [remember, setRemember] = useState(false)
  const [auto, setAuto] = useState(false)
  const [error, setError] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [pending, setPending] = useState(false)
  const [prefsVersion, setPrefsVersion] = useState(0)
  const restored = useRef(false)

  useEffect(() => {
    document.title =
      phase === 'home' ? '内部首页 · 江苏中舜园林景观有限公司' : '登录 · 江苏中舜园林景观有限公司'
  }, [phase])

  async function loginWith(nextPhone: string, nextPassword: string, keepRemember: boolean, keepAuto: boolean) {
    setPending(true)
    setError('')
    try {
      const response = await fetch('/api/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ phone: nextPhone, password: nextPassword }),
      })
      const data = (await response.json()) as { error?: string; name?: string; phone?: string }
      if (!response.ok || !data.phone || !data.name) {
        setError(data.error || '手机号或密码不正确')
        return false
      }
      const matched: StaffAccount = { phone: data.phone, name: data.name }
      saveLoginChoice(matched.phone, nextPassword, keepRemember, keepAuto, matched.name)
      setAccount(matched)
      setPhone(matched.phone)
      setPassword(nextPassword)
      setRemember(keepRemember)
      setAuto(keepAuto)
      setPhase('home')
      return true
    } catch {
      setError('登录服务暂时不可用')
      return false
    } finally {
      setPending(false)
    }
  }

  useEffect(() => {
    if (restored.current) return
    restored.current = true
    const prefs = loadPrefs()
    const saved = readSession()
    if (saved && !prefs.auto) {
      setPhase('home')
      setAccount(saved)
      setPhone(prefs.remember ? prefs.phone : saved.phone)
      setPassword(prefs.remember ? prefs.password : '')
      setRemember(prefs.remember)
      setAuto(false)
      return
    }
    setPhone(prefs.phone)
    setPassword(prefs.password)
    setRemember(prefs.remember || prefs.auto)
    setAuto(prefs.auto)
    if (prefs.remember || prefs.auto) setPrefsVersion(1)
    if (prefs.auto && prefs.phone && prefs.password) {
      void loginWith(prefs.phone, prefs.password, true, true)
    }
    // 存储只能在挂载后读。首屏若直接勾上，刷新后复选框画不出来。
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  function onRemember(checked: boolean) {
    setRemember(checked)
    if (!checked) setAuto(false)
  }

  function onAuto(checked: boolean) {
    setAuto(checked)
    if (checked) setRemember(true)
  }

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    const nextPhone = String(form.get('phone') ?? '').replace(/\D/g, '')
    const nextPassword = String(form.get('password') ?? '')
    setPhone(nextPhone)
    setPassword(nextPassword)

    if (!nextPhone) {
      setError('请输入手机号')
      return
    }
    if (!/^1\d{10}$/.test(nextPhone)) {
      setError('请输入 11 位手机号')
      return
    }
    if (!nextPassword) {
      setError('请输入密码')
      return
    }

    const keepRemember = remember || auto
    await loginWith(nextPhone, nextPassword, keepRemember, auto)
  }

  function onLogout() {
    disableAutoLogin()
    const prefs = loadPrefs()
    setPhase('login')
    setAccount(null)
    setPhone(prefs.phone)
    setPassword(prefs.password)
    setRemember(prefs.remember)
    setAuto(false)
    setError('')
    setShowPassword(false)
  }

  if (phase === 'home' && account) {
    return (
      <div className="zs-root">
        <header className="zs-top">
          <div className="zs-top-brand">
            <Mark />
            <div>
              <p className="zs-top-kicker">内部页面</p>
              <p className="zs-top-name">江苏中舜园林景观有限公司</p>
            </div>
          </div>
          <div className="zs-top-user">
            <span>{account.name}</span>
            <span className="zs-top-phone">{maskPhone(account.phone)}</span>
            <button type="button" className="zs-logout" onClick={onLogout}>
              退出登录
            </button>
          </div>
        </header>
        <main className="zs-home">
          <p className="zs-kicker">已登录</p>
          <h1>内部首页</h1>
          <p className="zs-lead">当前账号可以查看公司内部页面。退出后需重新登录。</p>
          <section className="zs-grid">
            <article className="zs-card">
              <h2>当前账号</h2>
              <dl>
                <div>
                  <dt>姓名</dt>
                  <dd>{account.name}</dd>
                </div>
                <div>
                  <dt>手机号</dt>
                  <dd>{maskPhone(account.phone)}</dd>
                </div>
                <div>
                  <dt>自动登录</dt>
                  <dd>{auto ? '已开启，下次打开直接进入' : '未开启'}</dd>
                </div>
              </dl>
            </article>
            <article className="zs-card">
              <h2>公司</h2>
              <dl>
                <div>
                  <dt>名称</dt>
                  <dd>江苏中舜园林景观有限公司</dd>
                </div>
                <div>
                  <dt>信用代码</dt>
                  <dd>9132011433930744XD</dd>
                </div>
                <div>
                  <dt>法定代表人</dt>
                  <dd>丁茜</dd>
                </div>
                <div>
                  <dt>成立日期</dt>
                  <dd>2015-05-11</dd>
                </div>
                <div>
                  <dt>注册资本</dt>
                  <dd>1000 万元人民币</dd>
                </div>
                <div>
                  <dt>地址</dt>
                  <dd>南京市雨花台区雨花街道 77 号-58 屋</dd>
                </div>
              </dl>
            </article>
          </section>
          <article className="zs-card zs-card-wide">
            <h2>经营范围</h2>
            <p>
              园林景观工程、室内外装饰工程、市政工程、灌溉工程、土石方工程、消防工程、幕墙工程的设计与施工；花卉、苗木、建材、电线电缆销售；门窗与电气设备销售、安装；劳务、物业管理与绿化养护。
            </p>
          </article>
        </main>
      </div>
    )
  }

  return (
    <div className="zs-root">
      <div className="zs-login">
        <section className="zs-hero">
          <div className="zs-hero-pattern" aria-hidden="true" />
          <div className="zs-hero-body">
            <Mark />
            <p className="zs-hero-en">Jiangsu Zhongshun</p>
            <h1>
              江苏中舜
              <br />
              园林景观有限公司
            </h1>
            <p className="zs-hero-line">园林 · 市政 · 绿化养护</p>
          </div>
          <p className="zs-hero-foot">南京市雨花台区 · 内部使用</p>
        </section>
        <section className="zs-panel">
          <form className="zs-form" onSubmit={onSubmit} noValidate>
            <p className="zs-kicker">内部登录</p>
            <h2>进入工作页</h2>
            <p className="zs-form-lead">输入手机号和密码。记住账号后，下次会自动填好。</p>
            <label className="zs-field" htmlFor="zs-phone">
              <span>手机号</span>
              <input
                id="zs-phone"
                name="phone"
                type="tel"
                inputMode="numeric"
                autoComplete="tel"
                placeholder="11 位手机号"
                maxLength={11}
                value={phone}
                onChange={(event) => {
                  setPhone(event.target.value.replace(/\D/g, '').slice(0, 11))
                  setError('')
                }}
              />
            </label>
            <label className="zs-field" htmlFor="zs-password">
              <span>密码</span>
              <span className="zs-password">
                <input
                  id="zs-password"
                  name="password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="current-password"
                  placeholder="请输入密码"
                  value={password}
                  onChange={(event) => {
                    setPassword(event.target.value)
                    setError('')
                  }}
                />
                <button
                  type="button"
                  className="zs-ghost"
                  onClick={() => setShowPassword((value) => !value)}
                  aria-label={showPassword ? '隐藏密码' : '显示密码'}
                >
                  {showPassword ? '隐藏' : '显示'}
                </button>
              </span>
            </label>
            <div className="zs-checks">
              <label htmlFor="zs-remember">
                <input
                  key={`remember-${prefsVersion}`}
                  id="zs-remember"
                  type="checkbox"
                  checked={remember}
                  onChange={(event) => onRemember(event.target.checked)}
                />
                记住账号密码
              </label>
              <label htmlFor="zs-auto">
                <input
                  key={`auto-${prefsVersion}`}
                  id="zs-auto"
                  type="checkbox"
                  checked={auto}
                  onChange={(event) => onAuto(event.target.checked)}
                />
                自动登录
              </label>
            </div>
            <p className="zs-check-note">勾选自动登录后，下次打开这个地址会直接进入内部首页。</p>
            <p className="zs-error" role="alert">
              {error}
            </p>
            <button type="submit" className="zs-submit" disabled={pending}>
              {pending ? '登录中…' : '登录'}
            </button>
          </form>
        </section>
      </div>
    </div>
  )
}
