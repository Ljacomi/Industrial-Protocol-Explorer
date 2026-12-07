import { describe, expect, it } from 'vitest'
import { checksum16, hexBytes } from '../src/core/bytes'
import type { Lesson, SecurityOptions } from '../src/core/types'
import { buildModbusTcp } from '../src/lessons/modbus-tcp'
import { exceptionResponse, modbusTcp, pduBytes, readHoldingRegistersRequest, readHoldingRegistersResponse, writeSingleCoil, writeSingleRegister } from '../src/protocols/modbus'
import { SUITES } from '../src/protocols/tls'

const sec = (o: Partial<SecurityOptions> = {}): SecurityOptions => ({ enabled: false, tlsVersion: '1.3', suite: 0x1301, mutualAuth: true, view: 'wire', ...o })

describe('Modbus PDUs match the examples in the Modbus Application Protocol specification', () => {
  it('read holding registers', () => {
    expect(hexBytes(pduBytes(readHoldingRegistersRequest(0x6b, 3)))).toBe('03 00 6b 00 03')
    expect(hexBytes(pduBytes(readHoldingRegistersResponse(0x6b, [{ value: 0x022b }, { value: 0 }, { value: 0x64 }])))).toBe('03 06 02 2b 00 00 00 64')
  })
  it('write single coil and register', () => {
    expect(hexBytes(pduBytes(writeSingleCoil(0xac, true)))).toBe('05 00 ac ff 00')
    expect(hexBytes(pduBytes(writeSingleRegister(1, 3)))).toBe('06 00 01 00 03')
  })
  it('exception', () => {
    expect(hexBytes(pduBytes(exceptionResponse(1, 2)))).toBe('81 02')
  })
  it('MBAP header', () => {
    expect(hexBytes(modbusTcp(1, 1, readHoldingRegistersRequest(0, 4), true).bytes)).toBe('00 01 00 00 00 06 01 03 00 00 00 04')
  })
})

describe('internet checksum', () => {
  it('matches a known IPv4 header', () => {
    const header = [0x45, 0, 0, 0x73, 0, 0, 0x40, 0, 0x40, 0x11, 0, 0, 0xc0, 0xa8, 0, 1, 0xc0, 0xa8, 0, 0xc7]
    expect(checksum16(header)).toBe(0xb861)
  })
})

const u16 = (b: Uint8Array, at: number): number => (b[at] << 8) | b[at + 1]

/** Structural checks every frame of every variant of a lesson has to pass. */
function checkLesson(lesson: Lesson): void {
  expect(lesson.events.length).toBeGreaterThan(0)
  for (const e of lesson.events) {
    expect(e.step).toBeLessThan(lesson.steps.length)
    const { layers, bytes } = e.frame
    expect(bytes.length).toBe(layers.reduce((n, l) => n + l.bytes.length, 0))
    for (const layer of [...layers, ...(e.frame.inner ?? [])]) {
      // fields tile the layer: no gaps, no overlaps
      let at = 0
      for (const f of layer.fields) {
        expect(f.offset, `${layer.title} / ${f.name.en}`).toBe(at)
        at += f.length
      }
      expect(at, layer.title).toBe(layer.bytes.length)
    }
    const [, ip, tcp, ...payload] = layers
    expect(u16(ip.bytes, 2)).toBe(bytes.length - 14)
    expect(checksum16(ip.bytes)).toBe(0)
    const tcpLength = bytes.length - 34
    const pseudo = [...ip.bytes.subarray(12, 20), 0, 6, tcpLength >> 8, tcpLength & 0xff]
    expect(checksum16([...pseudo, ...bytes.subarray(34)])).toBe(0)
    expect(tcp.bytes.length).toBe((tcp.bytes[12] >> 4) * 4)
    for (const layer of payload) {
      if (layer.kind === 'modbus') expect(u16(layer.bytes, 4)).toBe(layer.bytes.length - 6)
      if (layer.kind === 'tls') {
        // every record's length field leads exactly to the next record
        let at = 0
        while (at < layer.bytes.length) {
          expect([20, 21, 22, 23]).toContain(layer.bytes[at])
          at += 5 + u16(layer.bytes, at + 3)
        }
        expect(at).toBe(layer.bytes.length)
        expect(layer.bytes.length).toBeLessThanOrEqual(1460)
      }
    }
  }
  // steps are visited in order and none is empty
  const steps = lesson.events.map((e) => e.step)
  expect([...steps].sort((a, b) => a - b)).toEqual(steps)
  expect(new Set(steps).size).toBe(lesson.steps.length)
}

describe('Modbus TCP lesson', () => {
  it('plain: frame sizes match a real capture', () => {
    const lesson = buildModbusTcp(sec())
    checkLesson(lesson)
    expect(lesson.events.slice(0, 5).map((e) => e.frame.bytes.length)).toEqual([66, 66, 54, 66, 71])
    expect(lesson.events[3].info.en).toBe('Query: Trans: 1; Unit: 1, Func: 3: Read Holding Registers')
    expect(lesson.events.at(-1)?.effects?.pump.state).toBe('off')
  })
  for (const suite of SUITES) {
    for (const mutualAuth of [true, false]) {
      it(`secured: ${suite.name}${mutualAuth ? ' with mTLS' : ''}`, () => {
        const lesson = buildModbusTcp(sec({ enabled: true, tlsVersion: suite.version, suite: suite.id, mutualAuth }))
        checkLesson(lesson)
        const data = lesson.events.filter((e) => e.frame.inner?.[0].kind === 'modbus')
        expect(data.length).toBe(8)
        for (const e of data) {
          const wire = hexBytes(e.frame.layers[3].bytes)
          const modbus = hexBytes(e.frame.inner![0].bytes)
          // Modbus is readable on the wire only with the NULL cipher
          expect(wire.includes(modbus)).toBe(!suite.confidential)
        }
        // the intruder never reaches the process
        expect(lesson.events.at(-1)?.info.en).toContain('RST')
        expect(lesson.events.some((e) => e.effects?.pump?.state === 'off')).toBe(false)
      })
    }
  }
})
