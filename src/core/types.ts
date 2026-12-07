/** Bilingual text. Every user-visible string in a lesson is one of these. */
export interface Txt {
  pt: string
  en: string
}
export const tx = (pt: string, en: string): Txt => ({ pt, en })
/** Same text in both languages (names, numbers, protocol terms). */
export const same = (s: string): Txt => ({ pt: s, en: s })

export type LayerKind = 'eth' | 'ip' | 'tcp' | 'tls' | 'modbus'

export type FieldFlag =
  /** A value that differs in every real capture (addresses, random numbers). */
  | 'example'
  /** Bytes the lesson cannot show for real: ciphertext, signatures, certificates. */
  | 'opaque'

export interface Field {
  name: Txt
  value: Txt
  note?: Txt
  /** Offset inside the layer, in bytes. */
  offset: number
  length: number
  flag?: FieldFlag
  /** Sub-heading inside a layer, e.g. one TLS record. */
  group?: Txt
}

export interface Layer {
  kind: LayerKind
  title: string
  summary?: Txt
  fields: Field[]
  bytes: Uint8Array
}

export interface Frame {
  layers: Layer[]
  bytes: Uint8Array
  /** What is inside the encrypted part, as someone holding the session keys sees it. */
  inner?: Layer[]
}

export type EventKind = 'tcp' | 'tls' | 'request' | 'response' | 'attack' | 'reject'

export interface ProcessValue {
  /** Machine-readable state, used to style the node. */
  state?: 'on' | 'off'
  text: Txt
}

export interface PacketEvent {
  no: number
  /** Seconds since the first packet. */
  t: number
  from: string
  to: string
  /** Node ids the frame travels through, endpoints included. */
  path: string[]
  proto: string
  info: Txt
  /** Info line when the viewer holds the session keys. */
  infoClear?: Txt
  /** Short label on the animated token. */
  badge: string
  kind: EventKind
  step: number
  frame: Frame
  /** Process values that change when this frame arrives. */
  effects?: Record<string, ProcessValue>
}

export type NodeShape = 'workstation' | 'laptop' | 'switch' | 'plc' | 'pump' | 'tank'

export interface TopoNode {
  id: string
  name: Txt
  sub?: Txt
  level: number
  /** Position on the level plane, in grid units. */
  x: number
  y: number
  shape: NodeShape
  hostile?: boolean
  /** Process value shown next to the node. */
  processKey?: string
}

export type LinkMedium = 'ethernet' | 'hardwired'

export interface TopoLink {
  a: string
  b: string
  medium: LinkMedium
  label?: Txt
}

export interface Level {
  level: number
  name: Txt
}

export interface Step {
  title: Txt
  subtitle: Txt
  body: Txt
  facts: [Txt, Txt][]
}

export interface Lesson {
  id: string
  name: string
  tagline: Txt
  headline: Txt
  overview: Txt
  facts: [Txt, Txt][]
  levels: Level[]
  nodes: TopoNode[]
  links: TopoLink[]
  steps: Step[]
  events: PacketEvent[]
  process: Record<string, ProcessValue>
  /** Legend for the packet list. */
  note?: Txt
}

export type TlsVersion = '1.2' | '1.3'

export interface SecurityOptions {
  enabled: boolean
  tlsVersion: TlsVersion
  /** IANA cipher suite number. */
  suite: number
  mutualAuth: boolean
  /** 'wire': what a sniffer sees. 'clear': what the endpoints see. */
  view: 'wire' | 'clear'
}

export interface LessonEntry {
  id: string
  name: string
  tagline: Txt
  phase: number
  /** Present when the lesson is implemented. */
  build?: (sec: SecurityOptions) => Lesson
  /** True when the lesson has a secured variant. */
  securable?: boolean
}
