import { checksum16, concat, hex0x, LayerBuilder } from '../core/bytes'
import { same, tx, type Frame, type Layer } from '../core/types'

export interface Host {
  ip: string
  mac: string
  /** Initial TTL: tells operating systems apart (128 Windows, 64 Linux and most embedded stacks). */
  ttl: number
}

const ipBytes = (ip: string): number[] => ip.split('.').map(Number)
const macBytes = (mac: string): number[] => mac.split(':').map((h) => parseInt(h, 16))

export function ethernet(src: Host, dst: Host): Layer {
  const b = new LayerBuilder('eth', 'Ethernet II')
  b.raw(
    tx('Destino', 'Destination'),
    macBytes(dst.mac),
    dst.mac,
    tx('Placa de rede de quem recebe. Estão na mesma rede, então o quadro vai direto, sem roteador.', 'Network card of the receiver. Both are on the same network, so the frame goes straight there, with no router.'),
    'example',
  )
  b.raw(tx('Origem', 'Source'), macBytes(src.mac), src.mac, tx('Placa de rede de quem envia.', 'Network card of the sender.'), 'example')
  b.u16(tx('Tipo', 'Type'), 0x0800, '0x0800 (IPv4)', tx('O que o quadro carrega.', 'What the frame carries.'))
  return b.build(same(`${src.mac} → ${dst.mac}`))
}

export function ipv4(src: Host, dst: Host, id: number, payloadLength: number): Layer {
  const b = new LayerBuilder('ip', 'IPv4')
  const total = 20 + payloadLength
  b.u8(tx('Versão, tamanho do cabeçalho', 'Version, header length'), 0x45, tx('4, 20 bytes', '4, 20 bytes'), tx('IPv4, sem opções.', 'IPv4, with no options.'))
  b.u8(tx('DSCP, ECN', 'DSCP, ECN'), 0, '0, 0', tx('Marcas de prioridade; 0 é tráfego comum.', 'Priority marks; 0 is ordinary traffic.'))
  b.u16(tx('Tamanho total', 'Total length'), total, `${total} bytes`, tx('Este cabeçalho e tudo que vem dentro.', 'This header and everything inside it.'))
  b.u16(tx('Identificação', 'Identification'), id, hex0x(id, 4), tx('Permite remontar o pacote se ele for fragmentado.', 'Lets the receiver reassemble the packet if it gets split.'), 'example')
  b.u16(tx('Flags, deslocamento', 'Flags, offset'), 0x4000, tx('DF (não fragmentar)', "DF (don't fragment)"))
  b.u8(tx('Tempo de vida (TTL)', 'Time to live'), src.ttl, String(src.ttl), tx('Saltos restantes. O valor inicial varia com o sistema de quem envia.', "Hops left. The starting value depends on the sender's system."))
  b.u8(tx('Protocolo', 'Protocol'), 6, '6 (TCP)')
  const ck = b.u16(tx('Checksum do cabeçalho', 'Header checksum'), 0)
  b.raw(tx('Origem', 'Source'), ipBytes(src.ip), src.ip)
  b.raw(tx('Destino', 'Destination'), ipBytes(dst.ip), dst.ip)
  const sum = checksum16(b.bytes())
  b.patch(ck, [sum >> 8, sum & 0xff], hex0x(sum, 4))
  return b.build(same(`${src.ip} → ${dst.ip}`))
}

export const FIN = 1
export const SYN = 2
export const RST = 4
export const PSH = 8
export const ACK = 16

const FLAG_NAMES: [number, string][] = [
  [SYN, 'SYN'],
  [FIN, 'FIN'],
  [RST, 'RST'],
  [PSH, 'PSH'],
  [ACK, 'ACK'],
]
export const flagNames = (flags: number): string =>
  FLAG_NAMES.filter(([bit]) => flags & bit)
    .map(([, n]) => n)
    .join(', ')

export interface TcpSegment {
  src: Host
  dst: Host
  srcPort: number
  dstPort: number
  seq: number
  ack: number
  /** Sequence numbers relative to each side's first one, as Wireshark shows them. */
  relSeq: number
  relAck: number
  flags: number
  payload: Uint8Array
}

export function tcp(s: TcpSegment): Layer {
  const b = new LayerBuilder('tcp', 'TCP')
  const syn = (s.flags & SYN) !== 0
  const headerLength = syn ? 32 : 20
  b.u16(tx('Porta de origem', 'Source port'), s.srcPort)
  b.u16(tx('Porta de destino', 'Destination port'), s.dstPort)
  b.u32(
    tx('Número de sequência', 'Sequence number'),
    s.seq,
    tx(`${s.relSeq} (relativo)`, `${s.relSeq} (relative)`),
    tx('Posição do primeiro byte deste segmento no fluxo de quem envia.', "Position of this segment's first byte in the sender's stream."),
    'example',
  )
  b.u32(
    tx('Número de confirmação', 'Acknowledgment number'),
    s.flags & ACK ? s.ack : 0,
    s.flags & ACK ? tx(`${s.relAck} (relativo)`, `${s.relAck} (relative)`) : '0',
    tx('Próximo byte que este lado espera receber.', 'Next byte this side expects to receive.'),
    s.flags & ACK ? 'example' : undefined,
  )
  b.u8(tx('Tamanho do cabeçalho', 'Header length'), (headerLength / 4) << 4, `${headerLength} bytes`)
  b.u8(tx('Flags', 'Flags'), s.flags, `${hex0x(s.flags)} (${flagNames(s.flags)})`)
  b.u16(tx('Janela', 'Window'), 64240, '64240', tx('Quantos bytes este lado aceita receber agora.', 'How many bytes this side can take right now.'))
  const ck = b.u16(tx('Checksum', 'Checksum'), 0)
  b.u16(tx('Ponteiro de urgência', 'Urgent pointer'), 0)
  if (syn) {
    b.raw(
      tx('Opções', 'Options'),
      [0x02, 0x04, 0x05, 0xb4, 0x01, 0x03, 0x03, 0x08, 0x01, 0x01, 0x04, 0x02],
      tx('MSS 1460, escala de janela 8, SACK permitido', 'MSS 1460, window scale 8, SACK permitted'),
      tx('Negociadas só na abertura da conexão.', 'Negotiated only when the connection opens.'),
    )
  }
  const length = headerLength + s.payload.length
  const pseudo = Uint8Array.from([...ipBytes(s.src.ip), ...ipBytes(s.dst.ip), 0, 6, length >> 8, length & 0xff])
  const sum = checksum16(concat([pseudo, b.bytes(), s.payload]))
  b.patch(ck, [sum >> 8, sum & 0xff], hex0x(sum, 4))
  return b.build(same(`${s.srcPort} → ${s.dstPort} [${flagNames(s.flags)}]`))
}

interface Side {
  host: Host
  port: number
  isn: number
  /** Bytes of sequence space used so far. */
  sent: number
  ipId: number
}

/** One TCP connection. Keeps both sides' sequence numbers consistent across the frames it emits. */
export class TcpConnection {
  private client: Side
  private server: Side

  constructor(client: Host, clientPort: number, clientIsn: number, server: Host, serverPort: number, serverIsn: number) {
    this.client = { host: client, port: clientPort, isn: clientIsn, sent: 0, ipId: clientIsn & 0xffff }
    this.server = { host: server, port: serverPort, isn: serverIsn, sent: 0, ipId: serverIsn & 0xffff }
  }

  get clientPort(): number {
    return this.client.port
  }
  get serverPort(): number {
    return this.server.port
  }

  /** Builds one segment. `payload` layers ride inside it; `inner` is their decrypted form, if any. */
  segment(fromClient: boolean, flags: number, payload: Layer[] = [], inner?: Layer[]): { frame: Frame; info: string } {
    const me = fromClient ? this.client : this.server
    const peer = fromClient ? this.server : this.client
    const data = concat(payload.map((l) => l.bytes))
    const tcpLayer = tcp({
      src: me.host,
      dst: peer.host,
      srcPort: me.port,
      dstPort: peer.port,
      seq: (me.isn + me.sent) >>> 0,
      ack: (peer.isn + peer.sent) >>> 0,
      relSeq: me.sent,
      relAck: peer.sent,
      flags,
      payload: data,
    })
    // info line in the style of a capture tool
    const info = `${me.port} → ${peer.port} [${flagNames(flags)}] Seq=${me.sent}${flags & ACK ? ` Ack=${peer.sent}` : ''}`
    const ip = ipv4(me.host, peer.host, me.ipId, tcpLayer.bytes.length + data.length)
    me.ipId = (me.ipId + 1) & 0xffff
    me.sent += data.length + (flags & (SYN | FIN) ? 1 : 0)
    const layers = [ethernet(me.host, peer.host), ip, tcpLayer, ...payload]
    return { frame: { layers, bytes: concat(layers.map((l) => l.bytes)), inner }, info }
  }
}
