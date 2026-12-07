import { h } from '../i18n'
import type { Lesson, PacketEvent, ProcessValue, TopoNode } from '../core/types'

/**
 * The plant as terraces, one per Purdue level, in a flattened isometric
 * projection: supervision at the top, the process at the bottom. Frames
 * between levels travel along the links that cross from one terrace to the next.
 */

const U = 46
const KX = 0.88
const KY = 0.36
/** Each level is a terrace: shifted along the grid's x axis and dropped by DROP pixels. */
const SHIFT = 7.4
const DROP = 46
const W = 7
const D = 3

type P = [number, number]

function levelIndex(lesson: Lesson, level: number): number {
  return lesson.levels.findIndex((l) => l.level === level)
}

/** Grid position on a level plane to screen. `lift` raises the point, in pixels. */
function project(x: number, y: number, li: number, lift = 0): P {
  const gx = x + li * SHIFT
  return [(gx - y) * KX * U, (gx + y) * KY * U + li * DROP - lift]
}

const pts = (points: P[]): string => points.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(' ')

/** A box standing on the plane: top, front-left and front-right faces. */
function prism(cx: number, cy: number, li: number, w: number, d: number, height: number, z0 = 0, cls = ''): string {
  const corner = (dx: number, dy: number, lift: number): P => project(cx + dx * w * 0.5, cy + dy * d * 0.5, li, lift)
  const top = z0 + height
  const [a, b, c, e] = [corner(-1, -1, top), corner(1, -1, top), corner(1, 1, top), corner(-1, 1, top)]
  const [b0, c0, e0] = [corner(1, -1, z0), corner(1, 1, z0), corner(-1, 1, z0)]
  return (
    `<g class="prism ${cls}">` +
    `<polygon class="f-left" points="${pts([e, c, c0, e0])}"/>` +
    `<polygon class="f-right" points="${pts([c, b, b0, c0])}"/>` +
    `<polygon class="f-top" points="${pts([a, b, c, e])}"/>` +
    `</g>`
  )
}

/** A cylinder standing on the plane. */
function cylinder(cx: number, cy: number, li: number, r: number, height: number, z0 = 0, cls = ''): string {
  const rx = r * Math.SQRT2 * KX * U
  const ry = r * Math.SQRT2 * KY * U
  const [x, yb] = project(cx, cy, li, z0)
  const yt = yb - height
  return (
    `<g class="prism ${cls}">` +
    `<path class="f-left" d="M${x - rx},${yt} v${height} a${rx},${ry} 0 0 0 ${rx},${ry} v${-height} z"/>` +
    `<path class="f-right" d="M${x},${yt + ry} v${height} a${rx},${ry} 0 0 0 ${rx},${-ry} v${-height} z"/>` +
    `<ellipse class="f-top" cx="${x}" cy="${yt}" rx="${rx}" ry="${ry}"/>` +
    `</g>`
  )
}

/** Height of each node shape, for labels and frame paths. */
const HEIGHT: Record<TopoNode['shape'], number> = { workstation: 62, laptop: 40, switch: 16, plc: 50, pump: 44, tank: 66 }

function shape(n: TopoNode, li: number): string {
  const { x, y } = n
  switch (n.shape) {
    case 'workstation':
      return prism(x, y + 0.15, li, 1.0, 0.7, 20) + prism(x, y - 0.22, li, 1.05, 0.1, 42, 20, 'screen')
    case 'laptop':
      return prism(x, y + 0.1, li, 1.05, 0.75, 6) + prism(x, y - 0.3, li, 1.05, 0.08, 34, 6, 'screen')
    case 'switch': {
      let ports = ''
      for (let i = 0; i < 8; i++) {
        const [px, py] = project(x - 0.63 + i * 0.18, y + 0.42, li, 7)
        ports += `<rect class="port" x="${(px - 2.5).toFixed(1)}" y="${(py - 2.5).toFixed(1)}" width="5" height="5" rx="1"/>`
      }
      return prism(x, y, li, 1.7, 0.85, 16) + ports
    }
    case 'plc':
      return [-0.57, -0.19, 0.19, 0.57].map((dx, i) => prism(x + dx, y, li, 0.34, 0.6, i === 0 ? 50 : 44, 0, i === 0 ? 'psu' : 'module')).join('')
    case 'tank':
      return cylinder(x, y, li, 0.5, 66)
    case 'pump':
      return prism(x, y, li, 1.3, 0.7, 8) + cylinder(x - 0.2, y, li, 0.3, 36, 8, 'motor') + prism(x + 0.42, y, li, 0.3, 0.3, 22, 8)
  }
}

function anchor(lesson: Lesson, id: string, lift = 0): P {
  const n = lesson.nodes.find((x) => x.id === id) as TopoNode
  return project(n.x, n.y, levelIndex(lesson, n.level), lift)
}

/** Screen points a frame passes through. Used by the animation. */
export function framePath(lesson: Lesson, event: PacketEvent): P[] {
  return event.path.map((id) => {
    const n = lesson.nodes.find((x) => x.id === id) as TopoNode
    return anchor(lesson, id, HEIGHT[n.shape] + 14)
  })
}

export function renderTopology(lesson: Lesson, active: PacketEvent | undefined, process: Record<string, ProcessValue>): string {
  const levels = lesson.levels
  let planes = ''
  levels.forEach((level, li) => {
    const corners: P[] = [project(0, 0, li), project(W, 0, li), project(W, D, li), project(0, D, li)]
    const slab = 7
    const [, right, front, left] = corners
    let grid = ''
    for (let x = 1; x < W; x++) grid += `<line x1="${project(x, 0, li)[0]}" y1="${project(x, 0, li)[1]}" x2="${project(x, D, li)[0]}" y2="${project(x, D, li)[1]}"/>`
    for (let y = 1; y < D; y++) grid += `<line x1="${project(0, y, li)[0]}" y1="${project(0, y, li)[1]}" x2="${project(W, y, li)[0]}" y2="${project(W, y, li)[1]}"/>`
    planes +=
      `<g class="plane">` +
      `<polygon class="slab" points="${pts([left, front, right, [right[0], right[1] + slab], [front[0], front[1] + slab], [left[0], left[1] + slab]])}"/>` +
      `<polygon class="floor" points="${pts(corners)}"/>` +
      `<g class="grid">${grid}</g>` +
      `<text class="level" x="${left[0]}" y="${front[1] + 2}">${h(level.name)}</text>` +
      `</g>`
  })

  const onPath = (a: string, b: string): boolean => {
    if (!active) return false
    const p = active.path
    return p.some((id, i) => (id === a && p[i + 1] === b) || (id === b && p[i + 1] === a))
  }
  let links = ''
  for (const link of lesson.links) {
    const [x1, y1] = anchor(lesson, link.a, 4)
    const [x2, y2] = anchor(lesson, link.b, 4)
    const cls = `link ${link.medium}${onPath(link.a, link.b) ? ` active k-${active?.kind}` : ''}`
    links += `<line class="${cls}" x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}"/>`
    if (link.label) links += `<text class="link-label" x="${x1 + (x2 - x1) * 0.26 + 12}" y="${y1 + (y2 - y1) * 0.26 - 5}">${h(link.label)}</text>`
  }

  const order = [...lesson.nodes].sort((a, b) => levelIndex(lesson, b.level) - levelIndex(lesson, a.level) || a.x + a.y - (b.x + b.y))
  let nodes = ''
  for (const n of order) {
    const li = levelIndex(lesson, n.level)
    const value = n.processKey ? process[n.processKey] : undefined
    // labels sit on the floor in front of the node, clear of its neighbours along the terrace
    const [gx, gy] = project(n.x, n.y, li)
    const [lx, ly] = [gx - 34, gy - 12]
    const talking = active && (active.from === n.id || active.to === n.id)
    const cls = ['node', `s-${n.shape}`, n.hostile ? 'hostile' : '', value?.state === 'on' ? 'on' : '', talking ? 'talking' : ''].join(' ')
    let label = `<text class="name" x="${lx}" y="${ly + 40}">${h(n.name)}</text>`
    if (n.sub) label += `<text class="sub" x="${lx}" y="${ly + 56}">${h(n.sub)}</text>`
    if (value) {
      const text = h(value.text)
      const width = text.length * 7.2 + 18
      label += `<g class="readout ${value.state ?? ''}"><rect x="${lx - width / 2}" y="${ly + 62}" width="${width}" height="20" rx="10"/><text x="${lx}" y="${ly + 76}">${text}</text></g>`
    }
    nodes += `<g class="${cls}">${shape(n, li)}${label}</g>`
  }

  const token = `<g id="token" class="token" visibility="hidden"><circle r="9"/><g class="tag"><rect x="-20" y="-34" width="40" height="18" rx="9"/><text y="-21"></text></g></g>`
  const last = levels.length - 1
  const left = -D * KX * U - 30
  const right = project(W, 0, last)[0] + 70
  const bottom = project(W, D, last)[1] + 60
  return `<svg class="topology" viewBox="${left} -84 ${right - left} ${bottom + 84}" role="img">${planes}${links}${nodes}${token}</svg>`
}
