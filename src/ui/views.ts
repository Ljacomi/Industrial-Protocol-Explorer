import { hex } from '../core/bytes'
import type { Frame, Layer, Lesson, PacketEvent, SecurityOptions } from '../core/types'
import { esc, fmt, h, t, UI } from '../i18n'

export const infoOf = (e: PacketEvent, sec: SecurityOptions): string => t(sec.view === 'clear' && e.infoClear ? e.infoClear : e.info)
export const protoOf = (e: PacketEvent, sec: SecurityOptions): string => (sec.view === 'clear' && e.infoClear && e.frame.inner ? `${e.frame.inner[0].title} 🔓` : e.proto)
export const timeOf = (e: PacketEvent): string => `${e.t.toFixed(e.t < 10 ? 4 : 3)} s`

/** Sequence diagram of the frames sent so far. */
export function renderSequence(lesson: Lesson, shown: PacketEvent[], current: number, sec: SecurityOptions): string {
  const ids: string[] = []
  for (const e of lesson.events) for (const id of [e.from, e.to]) if (!ids.includes(id)) ids.push(id)
  const width = 760
  const left = 150
  const span = (width - left - 90) / Math.max(1, ids.length - 1)
  const xOf = (id: string): number => left + ids.indexOf(id) * span
  let y = 64
  let body = ''
  let step = -1
  let last = 0
  for (const e of shown) {
    if (e.step !== step) {
      step = e.step
      y += 14
      body += `<text class="seq-step" x="12" y="${y}">${esc(fmt(UI.stepOf, { a: step + 1, b: lesson.steps.length }))} · ${h(lesson.steps[step].title)}</text>`
      body += `<line class="seq-rule" x1="12" y1="${y + 7}" x2="${width - 12}" y2="${y + 7}"/>`
      y += 30
    } else if (e.t - last > 0.5) {
      body += `<text class="seq-gap" x="${width / 2}" y="${y - 6}">${esc(fmt(UI.later, { s: (e.t - last).toFixed(2) }))}</text>`
      y += 16
    }
    last = e.t
    const x1 = xOf(e.from)
    const x2 = xOf(e.to)
    const dir = x2 > x1 ? 1 : -1
    const info = infoOf(e, sec)
    const text = info.length > 54 ? info.slice(0, 53) + '…' : info
    body +=
      `<g class="seq-arrow k-${e.kind}${e.no === current ? ' current' : ''}" data-action="select" data-no="${e.no}">` +
      `<text class="seq-time" x="${x1 < x2 ? x1 - 10 : x1 + 10}" y="${y + 4}" text-anchor="${x1 < x2 ? 'end' : 'start'}">${timeOf(e)}</text>` +
      `<text class="seq-info" x="${(x1 + x2) / 2}" y="${y - 7}">${esc(text)}</text>` +
      `<line x1="${x1}" y1="${y}" x2="${x2 - dir * 8}" y2="${y + 5}"/>` +
      `<polygon points="${x2},${y + 5} ${x2 - dir * 10},${y + 0.5} ${x2 - dir * 10},${y + 9.5}"/>` +
      `</g>`
    y += 34
  }
  const bottom = Math.max(y, 200)
  let lines = ''
  for (const id of ids) {
    const n = lesson.nodes.find((x) => x.id === id)
    if (!n) continue
    const x = xOf(id)
    lines += `<line class="lifeline${n.hostile ? ' hostile' : ''}" x1="${x}" y1="52" x2="${x}" y2="${bottom}"/>`
    lines += `<text class="seq-name${n.hostile ? ' hostile' : ''}" x="${x}" y="24">${h(n.name)}</text>`
    if (n.sub) lines += `<text class="seq-sub" x="${x}" y="42">${h(n.sub)}</text>`
  }
  return `<svg class="sequence" viewBox="0 0 ${width} ${bottom + 12}" width="${width}" role="img">${lines}${body}</svg>`
}

function fieldRows(layer: Layer, li: number, linked: boolean): string {
  let out = ''
  let group: string | undefined
  layer.fields.forEach((f, fi) => {
    const g = f.group ? t(f.group) : undefined
    if (g !== group) {
      group = g
      if (g) out += `<div class="group">${esc(g)}</div>`
    }
    const flag = f.flag === 'example' ? `<span class="flag ex" title="${h(UI.example)}">ex.</span>` : f.flag === 'opaque' ? `<span class="flag op" title="${h(UI.opaque)}">··</span>` : ''
    out +=
      `<div class="field"${linked ? ` data-f="${li}-${fi}"` : ''}>` +
      `<div class="fname">${h(f.name)}</div>` +
      `<div class="fval"><span>${h(f.value)}</span>${flag}${f.note ? `<p>${h(f.note)}</p>` : ''}</div>` +
      `</div>`
  })
  return out
}

function hexDump(frame: Frame): string {
  const owners: string[] = []
  frame.layers.forEach((layer, li) => {
    layer.fields.forEach((f, fi) => {
      for (let i = 0; i < f.length; i++) owners.push(`${li}-${fi}|${layer.kind}|${f.flag ?? ''}`)
    })
  })
  let out = ''
  for (let row = 0; row < frame.bytes.length; row += 16) {
    let cells = ''
    let ascii = ''
    for (let i = row; i < Math.min(row + 16, frame.bytes.length); i++) {
      const [f, kind, flag] = owners[i].split('|')
      const b = frame.bytes[i]
      cells += `<span class="b l-${kind}${flag === 'opaque' ? ' op' : ''}" data-f="${f}">${hex(b)}</span>${i % 16 === 7 ? '<span class="gap"></span>' : ''}`
      ascii += `<span data-f="${f}">${b >= 32 && b < 127 ? esc(String.fromCharCode(b)) : '.'}</span>`
    }
    out += `<div class="hexrow"><span class="off">${hex(row, 4)}</span><span class="cells">${cells}</span><span class="ascii">${ascii}</span></div>`
  }
  return out
}

/** Layer-by-layer breakdown of one frame, next to its hex dump. */
export function renderBytes(lesson: Lesson, e: PacketEvent | undefined, sec: SecurityOptions): string {
  if (!e) return `<p class="hint">${h(UI.pickFrame)}</p>`
  const { frame } = e
  const total = frame.bytes.length
  const bar = frame.layers.map((l) => `<div class="seg l-${l.kind}" style="flex:${Math.max(l.bytes.length, total * 0.07)}"><b>${esc(l.title)}</b><span>${l.bytes.length} B</span></div>`).join('')
  let fields = ''
  frame.layers.forEach((layer, li) => {
    fields += `<section class="layer l-${layer.kind}"><h4><b>${esc(layer.title)}</b> · ${layer.bytes.length} bytes${layer.summary ? `<span>${h(layer.summary)}</span>` : ''}</h4>${fieldRows(layer, li, true)}</section>`
  })
  if (frame.inner) {
    if (sec.view === 'clear') {
      fields += `<div class="inner"><h3>🔓 ${h(UI.inner)}</h3>`
      for (const layer of frame.inner) fields += `<section class="layer l-${layer.kind}"><h4><b>${esc(layer.title)}</b> · ${layer.bytes.length} bytes${layer.summary ? `<span>${h(layer.summary)}</span>` : ''}</h4>${fieldRows(layer, -1, false)}</section>`
      fields += `</div>`
    } else {
      fields += `<div class="inner locked"><span>🔒 ${h(UI.innerHidden)}</span><button class="btn small" data-action="view" data-value="clear">${h(UI.showClear)}</button></div>`
    }
  }
  const from = lesson.nodes.find((n) => n.id === e.from)
  const to = lesson.nodes.find((n) => n.id === e.to)
  return (
    `<div class="bytes-head"><span class="num k-${e.kind}">${e.no}</span><div><b>${esc(infoOf(e, sec))}</b>` +
    `<small>${timeOf(e)} · ${from ? h(from.name) : ''} → ${to ? h(to.name) : ''} · ${esc(e.proto)} · ${total} B</small></div>` +
    `<div class="nav"><button class="btn icon" data-action="select" data-no="${e.no - 1}" ${e.no <= 1 ? 'disabled' : ''} aria-label="${h(UI.back)}">‹</button>` +
    `<button class="btn icon" data-action="select" data-no="${e.no + 1}" aria-label="${h(UI.step)}">›</button></div></div>` +
    `<div class="layerbar">${bar}</div>` +
    `<div class="bytes-body"><div class="fields">${fields}</div>` +
    `<div class="hex"><div class="hex-title">${esc(fmt(UI.onWire, { n: total }))}</div>${hexDump(frame)}` +
    `<p class="legend"><span class="flag ex">ex.</span> ${h(UI.example)}<br><span class="flag op">··</span> ${h(UI.opaque)}</p></div></div>`
  )
}
