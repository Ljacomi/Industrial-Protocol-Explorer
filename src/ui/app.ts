import type { Lesson, PacketEvent, ProcessValue, SecurityOptions, Txt } from '../core/types'
import { esc, fmt, getLang, h, setLang, t, UI, type Lang } from '../i18n'
import { LESSONS, PHASES } from '../lessons'
import { suiteById, suitesFor } from '../protocols/tls'
import { framePath, renderTopology } from './topology'
import { infoOf, protoOf, renderBytes, renderSequence, timeOf } from './views'

type Tab = 'topology' | 'sequence' | 'bytes'

interface State {
  lessonId: string
  sec: SecurityOptions
  /** Number of frames sent so far. */
  cursor: number
  /** Frame pinned in the bytes view; otherwise it follows the cursor. */
  selected: number | null
  tab: Tab
  playing: boolean
  speed: number
  /** True once the current frame has reached its destination. */
  arrived: boolean
}

const REFERENCE_URL = 'https://protocol-explorer-alpha.vercel.app/'
const store = {
  get: (k: string): string | null => {
    try {
      return localStorage.getItem(`ipe:${k}`)
    } catch {
      return null
    }
  },
  set: (k: string, v: string): void => {
    try {
      localStorage.setItem(`ipe:${k}`, v)
    } catch {
      /* private mode: the choice just does not persist */
    }
  },
}

export function startApp(root: HTMLElement): void {
  const state: State = {
    lessonId: 'modbus-tcp',
    sec: { enabled: false, tlsVersion: '1.3', suite: 0x1301, mutualAuth: true, view: 'wire' },
    cursor: 0,
    selected: null,
    tab: 'topology',
    playing: false,
    speed: 1,
    arrived: true,
  }
  setLang((store.get('lang') as Lang) ?? (navigator.language.startsWith('pt') ? 'pt' : 'en'))
  const savedTheme = store.get('theme')
  document.documentElement.dataset.theme = savedTheme ?? (matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark')

  const entry = () => LESSONS.find((l) => l.id === state.lessonId) ?? LESSONS[0]
  let lesson: Lesson = entry().build!(state.sec)
  const rebuild = (): void => {
    lesson = entry().build!(state.sec)
    state.cursor = 0
    state.selected = null
    state.playing = false
    state.arrived = true
    epoch++
  }

  root.innerHTML =
    `<header class="top" id="top"></header><div class="secbar" id="secbar"></div>` +
    `<main class="grid"><aside class="panel side" id="side"></aside>` +
    `<section class="panel stage" id="stage"></section>` +
    `<aside class="panel detail" id="detail"></aside>` +
    `<section class="panel flow" id="flow"></section></main>` +
    `<footer class="foot" id="foot"></footer>`
  const $ = (id: string): HTMLElement => root.querySelector(`#${id}`) as HTMLElement

  const current = (): PacketEvent | undefined => lesson.events[state.cursor - 1]
  const shown = (): PacketEvent | undefined => (state.selected ? lesson.events[state.selected - 1] : current())
  const process = (): Record<string, ProcessValue> => {
    const p = { ...lesson.process }
    const upTo = state.arrived ? state.cursor : state.cursor - 1
    for (const e of lesson.events.slice(0, upTo)) Object.assign(p, e.effects)
    return p
  }

  // ── rendering ──────────────────────────────────────────────────────────
  const renderTop = (): void => {
    const securable = !!entry().securable
    $('top').innerHTML =
      `<div class="brand"><svg viewBox="0 0 32 32" aria-hidden="true"><path d="M16 3 29 10 16 17 3 10z" class="b1"/><path d="M3 15 16 22 29 15" class="b2"/><path d="M3 20.5 16 27.5 29 20.5" class="b3"/></svg>` +
      `<div><h1>Industrial Protocol Explorer</h1><p>${h(UI.tagline)}</p></div></div>` +
      `<div class="tools">` +
      `<label class="switch${securable ? '' : ' disabled'}" title="${securable ? '' : h(UI.securityOff)}"><input type="checkbox" data-change="security" ${state.sec.enabled ? 'checked' : ''} ${securable ? '' : 'disabled'}><span class="track"></span><span>${state.sec.enabled ? '🔒' : '🔓'} ${h(UI.security)}</span></label>` +
      `<div class="seg" role="group" aria-label="${h(UI.language)}">${(['pt', 'en'] as Lang[]).map((l) => `<button data-action="lang" data-value="${l}" class="${getLang() === l ? 'on' : ''}">${l.toUpperCase()}</button>`).join('')}</div>` +
      `<button class="btn icon" data-action="theme" aria-label="${h(UI.theme)}" title="${h(UI.theme)}">${document.documentElement.dataset.theme === 'dark' ? '☀' : '☾'}</button>` +
      `</div>`
  }

  const renderSecbar = (): void => {
    const bar = $('secbar')
    bar.hidden = !state.sec.enabled
    if (!state.sec.enabled) return
    const s = suiteById(state.sec.suite)
    const chip = (label: string, value: string, tone = ''): string => `<div class="chip ${tone}"><small>${esc(label)}</small><b>${esc(value)}</b></div>`
    const seg = (action: string, options: [string, string][], value: string): string =>
      `<div class="seg">${options.map(([v, label]) => `<button data-action="${action}" data-value="${v}" class="${v === value ? 'on' : ''}">${esc(label)}</button>`).join('')}</div>`
    bar.innerHTML =
      `<div class="controls">` +
      `<label><small>${h(UI.tlsVersion)}</small>${seg('tls', [['1.2', 'TLS 1.2'], ['1.3', 'TLS 1.3']], state.sec.tlsVersion)}</label>` +
      `<label><small>${h(UI.suite)}</small><select data-change="suite">${suitesFor(state.sec.tlsVersion).map((x) => `<option value="${x.id}" ${x.id === s.id ? 'selected' : ''}>${x.name}</option>`).join('')}</select></label>` +
      `<label class="check"><input type="checkbox" data-change="mutual" ${state.sec.mutualAuth ? 'checked' : ''}><span>${h(UI.mutual)}</span></label>` +
      `<label><small>${h(UI.view)}</small>${seg('view', [['wire', t(UI.wire)], ['clear', t(UI.clear)]], state.sec.view)}</label>` +
      `</div>` +
      `<div class="chips">` +
      chip(t(UI.keyExchange), s.keyExchange === 'ECDHE' ? 'ECDHE · x25519' : 'RSA') +
      chip(t(UI.authentication), s.auth === 'RSA' ? 'RSA 2048' : 'ECDSA P-256') +
      chip(t(UI.cipher), t(s.cipher), s.confidential ? '' : 'warn') +
      chip(t(UI.integrity), t(s.integrity)) +
      chip(t(UI.forwardSecrecy), t(s.forwardSecrecy ? UI.yes : UI.noWord), s.forwardSecrecy ? 'good' : 'warn') +
      chip(t(UI.confidentiality), t(s.confidential ? UI.yes : UI.noWord), s.confidential ? 'good' : 'warn') +
      `</div>` +
      `<p class="verdict">${h(s.verdict)}${state.sec.mutualAuth ? '' : ` <strong>${h(UI.mutualWarning)}</strong>`}</p>` +
      `<p class="fine">${h(UI.exampleNote)}</p>`
  }

  const renderSide = (): void => {
    let out = `<h2>${h(UI.lessons)}</h2>`
    PHASES.forEach((phase, i) => {
      out += `<h3>${h(phase)}</h3><ul class="lessons">`
      for (const l of LESSONS.filter((x) => x.phase === i + 1)) {
        const active = l.id === state.lessonId
        out += `<li class="${active ? 'active' : ''}${l.build ? '' : ' soon'}"><button ${l.build ? `data-action="lesson" data-value="${l.id}"` : 'disabled'}><b>${esc(l.name)}</b><span>${h(l.tagline)}</span>${l.build ? '' : `<em>${h(UI.soon)}</em>`}</button>`
        if (active) {
          const step = current()?.step ?? -1
          out += `<ol class="steps">${lesson.steps.map((s, si) => `<li class="${si === step ? 'now' : si < step ? 'done' : ''}"><button data-action="goto" data-value="${si}"><i>${si + 1}</i><b>${h(s.title)}</b><span>${h(s.subtitle)}</span></button></li>`).join('')}</ol>`
        }
        out += `</li>`
      }
      out += `</ul>`
    })
    $('side').innerHTML = out
  }

  const renderStage = (): void => {
    const tabs: [Tab, string][] = [
      ['topology', t(UI.topology)],
      ['sequence', t(UI.sequence)],
      ['bytes', t(UI.bytes)],
    ]
    const head = `<div class="tabs" role="tablist">${tabs.map(([id, label]) => `<button role="tab" data-action="tab" data-value="${id}" class="${state.tab === id ? 'on' : ''}" aria-selected="${state.tab === id}">${esc(label)}</button>`).join('')}</div>`
    let body: string
    if (state.tab === 'topology') body = `<div class="view topo">${renderTopology(lesson, current(), process())}</div>`
    else if (state.tab === 'sequence') body = `<div class="view seq">${renderSequence(lesson, lesson.events.slice(0, state.cursor), shown()?.no ?? 0, state.sec)}${state.cursor ? '' : `<p class="hint">${h(UI.empty)}</p>`}</div>`
    else body = `<div class="view bytes">${renderBytes(lesson, shown(), state.sec)}</div>`
    $('stage').innerHTML = head + body
    if (state.tab === 'sequence') {
      const view = $('stage').querySelector('.view') as HTMLElement
      view.scrollTop = view.scrollHeight
    }
  }

  const renderDetail = (): void => {
    const e = current()
    const facts = (rows: [Txt, Txt][]): string => `<dl>${rows.map(([k, v]) => `<dt>${h(k)}</dt><dd>${h(v)}</dd>`).join('')}</dl>`
    const about = `<h2>${esc(lesson.name)}</h2><p class="lead">${h(lesson.headline)}</p><p>${h(lesson.overview)}</p>${facts(lesson.facts)}`
    if (!e) {
      $('detail').innerHTML = `<div class="eyebrow">${h(UI.overview)}</div>${about}`
      return
    }
    const step = lesson.steps[e.step]
    const p = process()
    const proc = lesson.nodes
      .filter((n) => n.processKey)
      .map((n) => `<dt>${h(n.name)}</dt><dd class="${p[n.processKey!].state ?? ''}">${h(p[n.processKey!].text)}</dd>`)
      .join('')
    $('detail').innerHTML =
      `<div class="eyebrow">${esc(fmt(UI.stepOf, { a: e.step + 1, b: lesson.steps.length }))}</div>` +
      `<h2>${h(step.title)}</h2><p class="lead">${h(step.subtitle)}</p><p>${h(step.body)}</p>` +
      `<button class="card k-${e.kind}" data-action="select" data-no="${e.no}"><span class="badge">${esc(e.badge)}</span><b>${esc(infoOf(e, state.sec))}</b>` +
      `<small>${esc(fmt(UI.frameOf, { a: e.no, b: lesson.events.length }))} · ${esc(protoOf(e, state.sec))} · ${e.frame.bytes.length} B</small></button>` +
      facts(step.facts) +
      `<h3>${h(UI.process)}</h3><dl class="proc">${proc}</dl>` +
      `<details><summary>${h(UI.about)}</summary>${about}</details>`
  }

  const renderFlow = (): void => {
    const rows = lesson.events
      .slice(0, state.cursor)
      .map((e) => {
        const from = lesson.nodes.find((n) => n.id === e.from)
        const to = lesson.nodes.find((n) => n.id === e.to)
        return (
          `<tr class="k-${e.kind}${e.no === (shown()?.no ?? 0) ? ' current' : ''}" data-action="select" data-no="${e.no}" tabindex="0">` +
          `<td><span class="num">${e.no}</span></td><td>${timeOf(e)}</td><td>${from?.sub ? h(from.sub) : ''}</td><td>${to?.sub ? h(to.sub) : ''}</td>` +
          `<td>${esc(protoOf(e, state.sec))}</td><td>${esc(infoOf(e, state.sec))}</td><td>${e.frame.bytes.length} B</td></tr>`
        )
      })
      .join('')
    const done = state.cursor >= lesson.events.length
    $('flow').innerHTML =
      `<div class="flow-head"><h2>${h(UI.packets)}</h2>${lesson.note ? `<span class="note">${h(lesson.note)}</span>` : ''}` +
      `<div class="player"><select data-change="speed" aria-label="${h(UI.speed)}">${[0.5, 1, 2].map((v) => `<option value="${v}" ${v === state.speed ? 'selected' : ''}>${v}×</option>`).join('')}</select>` +
      `<button class="btn icon" data-action="back" ${state.cursor ? '' : 'disabled'} aria-label="${h(UI.back)}" title="${h(UI.back)} (←)">‹</button>` +
      `<button class="btn primary" data-action="play" ${done && !state.playing ? 'disabled' : ''} title="Space">${state.playing ? `❚❚ ${h(UI.pause)}` : `▶ ${h(UI.play)}`}</button>` +
      `<button class="btn" data-action="step" ${done ? 'disabled' : ''} title="→">${h(UI.step)} ›</button>` +
      `<button class="btn" data-action="reset" ${state.cursor ? '' : 'disabled'} title="R">↺ ${h(UI.reset)}</button></div></div>` +
      `<div class="table"><table><thead><tr><th>${h(UI.no)}</th><th>${h(UI.time)}</th><th>${h(UI.source)}</th><th>${h(UI.destination)}</th><th>${h(UI.protocol)}</th><th>${h(UI.info)}</th><th>${h(UI.size)}</th></tr></thead><tbody>${rows}</tbody></table>` +
      `${state.cursor ? '' : `<p class="hint">${h(UI.empty)}</p>`}</div>`
    const table = $('flow').querySelector('.table') as HTMLElement
    const row = table.querySelector('tr.current') as HTMLElement | null
    if (row) table.scrollTop = Math.max(0, row.offsetTop - table.clientHeight + row.offsetHeight + 8)
  }

  const renderFoot = (): void => {
    $('foot').innerHTML = `${h(UI.credit)} <a href="${REFERENCE_URL}" target="_blank" rel="noopener">Protocol Explorer</a> ${h(UI.creditBy)}`
  }

  const render = (): void => {
    document.documentElement.lang = getLang() === 'pt' ? 'pt-BR' : 'en'
    renderTop()
    renderSecbar()
    renderSide()
    renderStage()
    renderDetail()
    renderFlow()
    renderFoot()
  }

  // ── playback ───────────────────────────────────────────────────────────
  let epoch = 0
  const wait = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms))

  /** Moves the token along the frame's path. Resolves false if another action took over. */
  const animate = async (e: PacketEvent): Promise<boolean> => {
    const mine = ++epoch
    const token = $('stage').querySelector('#token') as SVGGElement | null
    const duration = 950 / state.speed
    if (!token || matchMedia('(prefers-reduced-motion: reduce)').matches) {
      await wait(token ? 250 : duration * 0.5)
      return mine === epoch
    }
    const points = framePath(lesson, e)
    const lengths = points.slice(1).map((p, i) => Math.hypot(p[0] - points[i][0], p[1] - points[i][1]))
    const total = lengths.reduce((a, b) => a + b, 0)
    const text = token.querySelector('text') as SVGTextElement
    const rect = token.querySelector('rect') as SVGRectElement
    text.textContent = e.badge
    const width = Math.max(30, e.badge.length * 7 + 16)
    rect.setAttribute('x', String(-width / 2))
    rect.setAttribute('width', String(width))
    token.setAttribute('class', `token k-${e.kind}`)
    token.setAttribute('visibility', 'visible')
    const start = performance.now()
    return new Promise((resolve) => {
      const frame = (now: number): void => {
        if (mine !== epoch) return resolve(false)
        const k = Math.min(1, (now - start) / duration)
        const eased = k < 0.5 ? 2 * k * k : 1 - (-2 * k + 2) ** 2 / 2
        let d = eased * total
        let i = 0
        while (i < lengths.length - 1 && d > lengths[i]) d -= lengths[i++]
        const f = lengths[i] ? d / lengths[i] : 0
        token.setAttribute('transform', `translate(${points[i][0] + (points[i + 1][0] - points[i][0]) * f},${points[i][1] + (points[i + 1][1] - points[i][1]) * f})`)
        if (k < 1) requestAnimationFrame(frame)
        else resolve(true)
      }
      requestAnimationFrame(frame)
    })
  }

  const advance = async (): Promise<boolean> => {
    if (state.cursor >= lesson.events.length) return false
    state.cursor++
    state.selected = null
    state.arrived = false
    render()
    const finished = await animate(current() as PacketEvent)
    if (!finished) return false
    state.arrived = true
    if (state.tab === 'topology') {
      // redraw with the process effects applied, keeping the token where it landed
      const token = $('stage').querySelector('#token')
      const transform = token?.getAttribute('transform')
      const cls = token?.getAttribute('class')
      const label = token?.querySelector('text')?.textContent ?? ''
      const rect = token?.querySelector('rect')
      const [x, w] = [rect?.getAttribute('x'), rect?.getAttribute('width')]
      renderStage()
      const fresh = $('stage').querySelector('#token')
      if (fresh && transform && cls) {
        fresh.setAttribute('transform', transform)
        fresh.setAttribute('class', cls)
        fresh.setAttribute('visibility', 'visible')
        ;(fresh.querySelector('text') as SVGTextElement).textContent = label
        if (x && w) {
          fresh.querySelector('rect')?.setAttribute('x', x)
          fresh.querySelector('rect')?.setAttribute('width', w)
        }
      }
    }
    renderDetail()
    return true
  }

  const play = async (): Promise<void> => {
    state.playing = true
    while (state.playing) {
      if (!(await advance())) break
      const next = lesson.events[state.cursor]
      if (!next) break
      // a longer breath before a new step begins
      await wait((next.step !== current()?.step ? 900 : 320) / state.speed)
    }
    state.playing = false
    renderFlow()
  }

  const settle = (): void => {
    epoch++
    state.playing = false
    state.arrived = true
  }

  // ── actions ────────────────────────────────────────────────────────────
  const actions: Record<string, (value: string, el: HTMLElement) => void> = {
    lang: (v) => {
      setLang(v as Lang)
      store.set('lang', v)
      render()
    },
    theme: () => {
      const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'
      document.documentElement.dataset.theme = next
      store.set('theme', next)
      renderTop()
    },
    lesson: (v) => {
      state.lessonId = v
      rebuild()
      render()
    },
    tab: (v) => {
      state.tab = v as Tab
      renderStage()
    },
    tls: (v) => {
      state.sec.tlsVersion = v as SecurityOptions['tlsVersion']
      state.sec.suite = suitesFor(state.sec.tlsVersion)[0].id
      rebuild()
      render()
    },
    view: (v) => {
      state.sec.view = v as SecurityOptions['view']
      render()
    },
    play: () => {
      if (state.playing) {
        settle()
        render()
      } else void play()
    },
    step: () => {
      settle()
      void advance()
    },
    back: () => {
      settle()
      state.cursor = Math.max(0, state.cursor - 1)
      state.selected = null
      render()
    },
    reset: () => {
      settle()
      state.cursor = 0
      state.selected = null
      render()
    },
    goto: (v) => {
      settle()
      const first = lesson.events.findIndex((e) => e.step === Number(v))
      state.cursor = first + 1
      state.selected = null
      render()
    },
    select: (_, el) => {
      const no = Number(el.dataset.no)
      if (no < 1) return
      settle()
      if (no > state.cursor) state.cursor = Math.min(no, lesson.events.length)
      state.selected = Math.min(no, lesson.events.length)
      state.tab = 'bytes'
      render()
    },
  }

  root.addEventListener('click', (ev) => {
    const el = (ev.target as HTMLElement).closest<HTMLElement>('[data-action]')
    if (!el || (el as HTMLButtonElement).disabled) return
    actions[el.dataset.action as string]?.(el.dataset.value ?? '', el)
  })
  root.addEventListener('change', (ev) => {
    const el = ev.target as HTMLInputElement | HTMLSelectElement
    switch (el.dataset.change) {
      case 'security':
        state.sec.enabled = (el as HTMLInputElement).checked
        rebuild()
        render()
        break
      case 'suite':
        state.sec.suite = Number(el.value)
        rebuild()
        render()
        break
      case 'mutual':
        state.sec.mutualAuth = (el as HTMLInputElement).checked
        rebuild()
        render()
        break
      case 'speed':
        state.speed = Number(el.value)
        break
    }
  })
  // hovering a field lights up its bytes, and the other way round
  root.addEventListener('mouseover', (ev) => {
    const el = (ev.target as HTMLElement).closest<HTMLElement>('[data-f]')
    for (const lit of root.querySelectorAll('.hl')) lit.classList.remove('hl')
    if (el) for (const match of root.querySelectorAll(`[data-f="${el.dataset.f}"]`)) match.classList.add('hl')
  })
  document.addEventListener('keydown', (ev) => {
    const target = ev.target as HTMLElement
    if (ev.ctrlKey || ev.metaKey || ev.altKey || /^(INPUT|SELECT|TEXTAREA)$/.test(target.tagName)) return
    if (ev.key === 'Enter' && target.dataset.action === 'select') return actions.select('', target)
    if (ev.key === ' ' && target.tagName !== 'BUTTON') {
      ev.preventDefault()
      actions.play('', target)
    } else if (ev.key === 'ArrowRight') actions.step('', target)
    else if (ev.key === 'ArrowLeft') actions.back('', target)
    else if (ev.key.toLowerCase() === 'r') actions.reset('', target)
  })

  render()
}
