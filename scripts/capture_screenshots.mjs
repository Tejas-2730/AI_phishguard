/**
 * PhishGuard – Product Screenshot Capture
 * ========================================
 * Drives headless Chrome over the DevTools Protocol (CDP) to log in through
 * the real UI and capture a full-viewport screenshot of every key page.
 *
 * Why CDP: the app uses an HttpOnly refresh cookie + in-memory access token,
 * so the login must happen inside the actual browser session. This script
 * performs the real login, then navigates each route and captures frames.
 *
 * Usage:
 *   node scripts/capture_screenshots.mjs [outDir]
 *
 * Requires: Node 20+ (built-in fetch + WebSocket), Chrome installed.
 */

import { spawn } from 'node:child_process'
import { mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'

const OUT_DIR = resolve(process.argv[2] ?? 'docs/screenshots')
const APP_URL = 'http://localhost:5173'
const CHROME =
  process.env.CHROME_PATH ??
  'C:/Program Files/Google/Chrome/Application/chrome.exe'
const DEBUG_PORT = 9333
const PROFILE_DIR = join(tmpdir(), `pg_chrome_shots_${process.pid}`)

const CREDS = {
  email: process.env.PG_SHOT_EMAIL ?? 'showcase@phishguard.io',
  password: process.env.PG_SHOT_PASSWORD ?? 'ShowcasePass123!',
}

const PAGES = [
  { route: '/landing', name: '00_landing', waitMs: 4500 },
  { route: '/dashboard', name: '01_dashboard', waitMs: 5000 },
  { route: '/analyze', name: '02_analysis', waitMs: 4500 },
  { route: '/soc/dashboard', name: '03_soc_dashboard', waitMs: 5500 },
  { route: '/soc/alerts', name: '04_alerts', waitMs: 5000 },
  { route: '/soc/graph', name: '05_knowledge_graph', waitMs: 6000 },
  { route: '/soc/assistant', name: '06_ai_analyst', waitMs: 5000 },
  { route: '/soc/reports', name: '07_reports', waitMs: 5000 },
  { route: '/settings', name: '08_settings', waitMs: 4500 },
]

let seq = 0
const pending = new Map() // id -> { resolve, reject }
const loadWaiters = []

function handleMessage(event) {
  let msg
  try {
    msg = JSON.parse(event.data)
  } catch {
    return
  }
  if (msg.id && pending.has(msg.id)) {
    const { resolve: ok, reject } = pending.get(msg.id)
    pending.delete(msg.id)
    if (msg.error) reject(new Error(JSON.stringify(msg.error)))
    else ok(msg.result)
  }
  if (msg.method === 'Page.loadEventFired' && loadWaiters.length) {
    loadWaiters.shift()()
  }
}

const send = (ws, method, params = {}) =>
  new Promise((resolveMsg, rejectMsg) => {
    const id = ++seq
    pending.set(id, { resolve: resolveMsg, reject: rejectMsg })
    ws.send(JSON.stringify({ id, method, params }))
  })

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

async function main() {
  mkdirSync(OUT_DIR, { recursive: true })
  console.log(`→ Screenshots → ${OUT_DIR}`)

  const chrome = spawn(
    CHROME,
    [
      '--headless=new',
      '--disable-gpu',
      '--no-first-run',
      '--no-default-browser-check',
      `--remote-debugging-port=${DEBUG_PORT}`,
      `--user-data-dir=${PROFILE_DIR}`,
      '--window-size=1920,1080',
      '--force-device-scale-factor=1',
      '--hide-scrollbars',
      'about:blank',
    ],
    { stdio: 'ignore' }
  )

  try {
    let version = null
    for (let i = 0; i < 40 && !version; i++) {
      await sleep(250)
      try {
        const res = await fetch(`http://127.0.0.1:${DEBUG_PORT}/json/version`)
        version = await res.json()
      } catch {
        /* not up yet */
      }
    }
    if (!version) throw new Error('Chrome DevTools endpoint did not come up')
    console.log('→ Chrome CDP ready:', version.Browser)

    const targetRes = await fetch(
      `http://127.0.0.1:${DEBUG_PORT}/json/new?${encodeURIComponent(APP_URL + '/login')}`,
      { method: 'PUT' }
    )
    const target = await targetRes.json()
    const ws = new WebSocket(target.webSocketDebuggerUrl)
    ws.addEventListener('message', handleMessage)
    await new Promise((r, j) => {
      ws.addEventListener('open', r)
      ws.addEventListener('error', j)
    })

    await send(ws, 'Page.enable')
    await send(ws, 'Runtime.enable')
    await send(ws, 'Network.enable')
    await send(ws, 'Emulation.setDeviceMetricsOverride', {
      width: 1920,
      height: 1080,
      deviceScaleFactor: 1,
      mobile: false,
    })

    // Navigate + wait for the load event (with a safety timeout). Only one
    // navigation is ever pending at a time, so stale waiters are cleared
    // before registering a new one (avoids a stale waiter stealing the next
    // nav's load event).
    const nav = (url, timeoutMs = 15000) =>
      new Promise((resolveNav) => {
        loadWaiters.length = 0
        const timer = setTimeout(() => {
          loadWaiters.length = 0
          resolveNav()
        }, timeoutMs)
        loadWaiters.push(() => {
          clearTimeout(timer)
          resolveNav()
        })
        send(ws, 'Page.navigate', { url }).catch(() => resolveNav())
      })

    const evalJs = async (expression) => {
      const { result } = await send(ws, 'Runtime.evaluate', {
        expression,
        returnByValue: true,
        awaitPromise: true,
      })
      if (result.exceptionDetails) {
        throw new Error(
          'JS eval failed: ' +
            (result.exceptionDetails.exception?.description ?? 'unknown')
        )
      }
      return result.value
    }

    const path = () =>
      evalJs('window.location.pathname').catch(() => '')

    // 1) Login through the real UI.
    await nav(APP_URL + '/login')
    await sleep(3000)
    const fill = await evalJs(`(() => {
      const setVal = (el, v) => {
        const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype
        Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, v)
        el.dispatchEvent(new Event('input', { bubbles: true }))
      }
      const email = document.querySelector('input[type="email"]')
      const pwd = document.querySelector('input[type="password"]')
      if (!email || !pwd) return 'missing-fields'
      setVal(email, ${JSON.stringify(CREDS.email)})
      setVal(pwd, ${JSON.stringify(CREDS.password)})
      return 'filled'
    })()`)
    console.log('→ Login form:', fill)
    await sleep(400)
    const submit = await evalJs(`(() => {
      const btn = [...document.querySelectorAll('button')].find(b => b.textContent.includes('Sign In'))
      if (btn) { btn.click(); return 'clicked' }
      const form = document.querySelector('form')
      if (form) { form.requestSubmit(); return 'submitted' }
      return 'no-button'
    })()`)
    console.log('→ Submit:', submit)

    let p = ''
    for (let i = 0; i < 40; i++) {
      await sleep(500)
      p = await path()
      if (p === '/dashboard') break
    }
    // HARD post-login assertion: we must be on /dashboard AND the login form
    // must be gone. Without this, a failed login silently yields a full set
    // of identical (useless) login-page screenshots.
    const dashboardRendered = await evalJs(
      'window.location.pathname === "/dashboard" && !document.querySelector("input[type=email]")'
    ).catch(() => false)
    console.log(`→ Post-login path: ${p} ${p === '/dashboard' ? '(OK)' : '(FAILED)'}`)
    if (!dashboardRendered) {
      throw new Error(
        'Login verification failed: not on an authenticated /dashboard view ' +
          '(path=' + p + '). Check credentials and backend auth cookie flow.'
      )
    }

    // 2) Capture each page.
    const results = []
    for (const page of PAGES) {
      try {
        await nav(APP_URL + page.route)
        await sleep(page.waitMs)
        await evalJs('window.scrollTo(0, 0)').catch(() => {})
        await sleep(600)
        const { data } = await send(ws, 'Page.captureScreenshot', {
          format: 'png',
          fromSurface: true,
        })
        const out = join(OUT_DIR, page.name + '.png')
        writeFileSync(out, Buffer.from(data, 'base64'))
        results.push(`${page.name}.png  <- ${page.route}`)
        console.log(`OK ${page.name}.png  (${page.route})`)
      } catch (err) {
        console.log(`FAIL ${page.name}: ${err.message}`)
      }
    }

    console.log('\n=== Captured ===')
    results.forEach((r) => console.log(r))

    ws.close()
    if (results.length !== PAGES.length) {
      throw new Error(
        `Only ${results.length}/${PAGES.length} screenshots captured`
      )
    }
  } finally {
    chrome.kill()
    // Always clean the throwaway Chrome profile. Chrome may briefly hold the
    // profile files open on Windows (EPERM), so retry a few times.
    for (let attempt = 0; attempt < 5; attempt++) {
      try {
        rmSync(PROFILE_DIR, { recursive: true, force: true })
        break
      } catch {
        await sleep(500)
      }
    }
  }
}

main()
  .then(() => process.exit(0))
  .catch((err) => {
    console.error('FATAL:', err.message)
    process.exit(1)
  })
