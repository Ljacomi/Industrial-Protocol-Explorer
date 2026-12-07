import { same, type Field, type FieldFlag, type Layer, type LayerKind, type Txt } from './types'

export const hex = (n: number, width = 2): string => n.toString(16).padStart(width, '0')
export const hex0x = (n: number, width = 2): string => '0x' + hex(n, width)
export const hexBytes = (b: ArrayLike<number>, sep = ' '): string => Array.from(b, (x) => hex(x)).join(sep)

export function concat(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let at = 0
  for (const p of parts) {
    out.set(p, at)
    at += p.length
  }
  return out
}

/** Internet checksum (RFC 1071): one's complement of the one's complement sum of 16-bit words. */
export function checksum16(data: ArrayLike<number>): number {
  let sum = 0
  for (let i = 0; i < data.length; i += 2) sum += (data[i] << 8) | (i + 1 < data.length ? data[i + 1] : 0)
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16)
  return ~sum & 0xffff
}

/** Deterministic stand-in for random bytes, so every build of a lesson shows the same example values. */
export function prng(seed: string): (n: number) => Uint8Array {
  let a = 2166136261
  for (let i = 0; i < seed.length; i++) a = Math.imul(a ^ seed.charCodeAt(i), 16777619)
  return (n) => {
    const out = new Uint8Array(n)
    for (let i = 0; i < n; i++) {
      a = (a + 0x6d2b79f5) | 0
      let t = Math.imul(a ^ (a >>> 15), 1 | a)
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
      out[i] = ((t ^ (t >>> 14)) >>> 0) & 0xff
    }
    return out
  }
}

/**
 * Writes a protocol layer field by field. The bytes and the field-by-field
 * explanation come from the same calls, so they cannot drift apart.
 */
export class LayerBuilder {
  private buf: number[] = []
  private fields: Field[] = []
  private group?: Txt

  constructor(
    readonly kind: LayerKind,
    readonly title: string,
  ) {}

  get length(): number {
    return this.buf.length
  }

  setGroup(group?: Txt): this {
    this.group = group
    return this
  }

  /** Adds raw bytes as one field and returns the field's index, for `patch`. */
  raw(name: Txt, bytes: ArrayLike<number>, value: Txt | string, note?: Txt, flag?: FieldFlag): number {
    this.fields.push({
      name,
      value: typeof value === 'string' ? same(value) : value,
      note,
      offset: this.buf.length,
      length: bytes.length,
      flag,
      group: this.group,
    })
    for (let i = 0; i < bytes.length; i++) this.buf.push(bytes[i] & 0xff)
    return this.fields.length - 1
  }

  private uint(size: number, name: Txt, v: number, value?: Txt | string, note?: Txt, flag?: FieldFlag): number {
    const bytes: number[] = []
    for (let i = size - 1; i >= 0; i--) bytes.push(Math.floor(v / 2 ** (8 * i)) & 0xff)
    return this.raw(name, bytes, value ?? String(v), note, flag)
  }
  u8(name: Txt, v: number, value?: Txt | string, note?: Txt, flag?: FieldFlag): number {
    return this.uint(1, name, v, value, note, flag)
  }
  u16(name: Txt, v: number, value?: Txt | string, note?: Txt, flag?: FieldFlag): number {
    return this.uint(2, name, v, value, note, flag)
  }
  u24(name: Txt, v: number, value?: Txt | string, note?: Txt, flag?: FieldFlag): number {
    return this.uint(3, name, v, value, note, flag)
  }
  u32(name: Txt, v: number, value?: Txt | string, note?: Txt, flag?: FieldFlag): number {
    return this.uint(4, name, v, value, note, flag)
  }

  /** Overwrites a field written earlier (checksums are computed after the rest). */
  patch(index: number, bytes: ArrayLike<number>, value: Txt | string): void {
    const f = this.fields[index]
    if (bytes.length !== f.length) throw new Error(`patch: ${f.name.en} is ${f.length} bytes`)
    for (let i = 0; i < bytes.length; i++) this.buf[f.offset + i] = bytes[i] & 0xff
    f.value = typeof value === 'string' ? same(value) : value
  }

  /** Appends another builder's bytes and fields. Fields keep their own group, or take the current one. */
  append(other: LayerBuilder): this {
    const base = this.buf.length
    for (const f of other.fields) this.fields.push({ ...f, offset: f.offset + base, group: f.group ?? this.group })
    this.buf.push(...other.buf)
    return this
  }

  bytes(): Uint8Array {
    return Uint8Array.from(this.buf)
  }

  build(summary?: Txt): Layer {
    return { kind: this.kind, title: this.title, summary, fields: this.fields, bytes: this.bytes() }
  }
}
