import { hex0x, LayerBuilder } from '../core/bytes'
import { tx, type Layer, type Txt } from '../core/types'

export const FUNCTION_NAMES: Record<number, string> = {
  1: 'Read Coils',
  2: 'Read Discrete Inputs',
  3: 'Read Holding Registers',
  4: 'Read Input Registers',
  5: 'Write Single Coil',
  6: 'Write Single Register',
  15: 'Write Multiple Coils',
  16: 'Write Multiple Registers',
}

export const EXCEPTION_NAMES: Record<number, string> = {
  1: 'Illegal function',
  2: 'Illegal data address',
  3: 'Illegal data value',
  4: 'Server device failure',
}

/** A Modbus PDU: the function code and its data, independent of the transport. */
export interface Pdu {
  functionCode: number
  /** Short label for packet lists, e.g. "Func: 3: Read Holding Registers". */
  label: string
  write(b: LayerBuilder): void
}

const fcField = (b: LayerBuilder, fc: number, note?: Txt): void => {
  b.u8(tx('Código de função', 'Function code'), fc, `${fc} (${FUNCTION_NAMES[fc]})`, note)
}

const label = (fc: number): string => `Func: ${fc}: ${FUNCTION_NAMES[fc]}`

export function readHoldingRegistersRequest(address: number, quantity: number): Pdu {
  return {
    functionCode: 3,
    label: label(3),
    write(b) {
      fcField(b, 3, tx('O que o cliente quer: ler registradores de retenção.', 'What the client wants: to read holding registers.'))
      b.u16(
        tx('Endereço inicial', 'Starting address'),
        address,
        String(address),
        tx(`Contado a partir de zero. Em muitos manuais este é o registrador 4${String(address + 1).padStart(4, '0')}.`, `Counted from zero. Many manuals call this register 4${String(address + 1).padStart(4, '0')}.`),
      )
      b.u16(tx('Quantidade', 'Quantity'), quantity, String(quantity), tx('Quantos registradores de 16 bits ler.', 'How many 16-bit registers to read.'))
    },
  }
}

export interface RegisterValue {
  value: number
  meaning?: Txt
}

export function readHoldingRegistersResponse(firstAddress: number, values: RegisterValue[]): Pdu {
  return {
    functionCode: 3,
    label: label(3),
    write(b) {
      fcField(b, 3, tx('O mesmo código do pedido: deu certo.', 'The same code as the request: it worked.'))
      b.u8(tx('Contagem de bytes', 'Byte count'), values.length * 2, String(values.length * 2), tx('Dois bytes por registrador.', 'Two bytes per register.'))
      values.forEach((r, i) => {
        b.u16(
          tx(`Registrador ${firstAddress + i}`, `Register ${firstAddress + i}`),
          r.value,
          `${r.value} (${hex0x(r.value, 4)})`,
          r.meaning ??
            tx('Só um número de 16 bits. O protocolo não diz a unidade nem a escala.', 'Just a 16-bit number. The protocol says nothing about its unit or scale.'),
        )
      })
    },
  }
}

/** Write Single Register. The response echoes the request byte for byte. */
export function writeSingleRegister(address: number, value: number, meaning?: Txt): Pdu {
  return {
    functionCode: 6,
    label: label(6),
    write(b) {
      fcField(b, 6)
      b.u16(tx('Endereço do registrador', 'Register address'), address, String(address))
      b.u16(tx('Valor', 'Value'), value, `${value} (${hex0x(value, 4)})`, meaning)
    },
  }
}

/** Write Single Coil. The response echoes the request byte for byte. */
export function writeSingleCoil(address: number, on: boolean, meaning?: Txt): Pdu {
  return {
    functionCode: 5,
    label: label(5),
    write(b) {
      fcField(b, 5)
      b.u16(tx('Endereço da bobina', 'Coil address'), address, String(address), meaning)
      b.u16(
        tx('Valor', 'Value'),
        on ? 0xff00 : 0x0000,
        on ? tx('0xFF00 (ligar)', '0xFF00 (on)') : tx('0x0000 (desligar)', '0x0000 (off)'),
        tx('Só dois valores são válidos: 0xFF00 liga, 0x0000 desliga.', 'Only two values are valid: 0xFF00 is on, 0x0000 is off.'),
      )
    },
  }
}

export function exceptionResponse(functionCode: number, exceptionCode: number): Pdu {
  const fc = functionCode | 0x80
  return {
    functionCode: fc,
    label: `Func: ${fc}: Exception: ${EXCEPTION_NAMES[exceptionCode]}`,
    write(b) {
      b.u8(
        tx('Código de função', 'Function code'),
        fc,
        `${fc} (${hex0x(fc)} = ${hex0x(functionCode)} + 0x80)`,
        tx('O código do pedido com o bit mais alto ligado: é assim que o servidor avisa que houve erro.', 'The request code with its top bit set: this is how the server says something went wrong.'),
      )
      b.u8(tx('Código de exceção', 'Exception code'), exceptionCode, `${exceptionCode} (${EXCEPTION_NAMES[exceptionCode]})`)
    },
  }
}

export function pduBytes(pdu: Pdu): Uint8Array {
  const b = new LayerBuilder('modbus', 'Modbus')
  pdu.write(b)
  return b.bytes()
}

/** Modbus/TCP ADU: the 7-byte MBAP header followed by the PDU. */
export function modbusTcp(transactionId: number, unitId: number, pdu: Pdu, isRequest: boolean): Layer {
  const pduLength = pduBytes(pdu).length
  const b = new LayerBuilder('modbus', 'Modbus/TCP')
  b.u16(
    tx('Identificador de transação', 'Transaction identifier'),
    transactionId,
    String(transactionId),
    tx('Escolhido pelo cliente e copiado na resposta, para casar pedido e resposta.', 'Chosen by the client and copied into the answer, to match request and response.'),
  )
  b.u16(tx('Identificador de protocolo', 'Protocol identifier'), 0, '0 (Modbus)')
  b.u16(tx('Comprimento', 'Length'), pduLength + 1, tx(`${pduLength + 1} bytes`, `${pduLength + 1} bytes`), tx('Bytes que ainda vêm depois deste campo.', 'Bytes still to come after this field.'))
  b.u8(
    tx('Identificador de unidade', 'Unit identifier'),
    unitId,
    String(unitId),
    tx('Endereço do escravo em linhas seriais. Em TCP só importa quando há um gateway no caminho.', 'The slave address on serial lines. Over TCP it only matters when a gateway is in the way.'),
  )
  pdu.write(b)
  return b.build(tx(`${isRequest ? 'Pedido' : 'Resposta'}: ${pdu.label}`, `${isRequest ? 'Query' : 'Response'}: ${pdu.label}`))
}
