import { hex0x, LayerBuilder, prng } from '../core/bytes'
import { same, tx, type Layer, type TlsVersion, type Txt } from '../core/types'

/**
 * TLS as a lesson shows it. The record and handshake structure, every length
 * and every identifier are real. Random values, keys, signatures, certificates
 * and ciphertext are deterministic stand-ins: nothing here runs a key exchange.
 */

export interface CipherSuite {
  id: number
  name: string
  version: TlsVersion
  keyExchange: 'RSA' | 'ECDHE'
  /** Key type in the certificates. */
  auth: 'RSA' | 'ECDSA'
  mode: 'gcm' | 'cbc' | 'null' | 'aead13'
  cipher: Txt
  integrity: Txt
  hashLength: 32 | 48
  forwardSecrecy: boolean
  confidential: boolean
  verdict: Txt
}

export const SUITES: CipherSuite[] = [
  {
    id: 0x1301,
    name: 'TLS_AES_128_GCM_SHA256',
    version: '1.3',
    keyExchange: 'ECDHE',
    auth: 'ECDSA',
    mode: 'aead13',
    cipher: same('AES-128-GCM'),
    integrity: tx('Tag AEAD de 16 bytes', '16-byte AEAD tag'),
    hashLength: 32,
    forwardSecrecy: true,
    confidential: true,
    verdict: tx('Escolha padrão do TLS 1.3. Rápida em CPUs com AES por hardware.', 'The TLS 1.3 default. Fast on CPUs with hardware AES.'),
  },
  {
    id: 0x1302,
    name: 'TLS_AES_256_GCM_SHA384',
    version: '1.3',
    keyExchange: 'ECDHE',
    auth: 'ECDSA',
    mode: 'aead13',
    cipher: same('AES-256-GCM'),
    integrity: tx('Tag AEAD de 16 bytes', '16-byte AEAD tag'),
    hashLength: 48,
    forwardSecrecy: true,
    confidential: true,
    verdict: tx('Chave de 256 bits. Um pouco mais cara por pacote; o Finished cresce para 48 bytes.', '256-bit key. Slightly costlier per packet; Finished grows to 48 bytes.'),
  },
  {
    id: 0x1303,
    name: 'TLS_CHACHA20_POLY1305_SHA256',
    version: '1.3',
    keyExchange: 'ECDHE',
    auth: 'ECDSA',
    mode: 'aead13',
    cipher: same('ChaCha20-Poly1305'),
    integrity: tx('Tag Poly1305 de 16 bytes', '16-byte Poly1305 tag'),
    hashLength: 32,
    forwardSecrecy: true,
    confidential: true,
    verdict: tx('Boa em controladores sem AES por hardware, comuns em dispositivos de campo.', 'Good on controllers without hardware AES, common in field devices.'),
  },
  {
    id: 0xc02b,
    name: 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256',
    version: '1.2',
    keyExchange: 'ECDHE',
    auth: 'ECDSA',
    mode: 'gcm',
    cipher: same('AES-128-GCM'),
    integrity: tx('Tag AEAD de 16 bytes', '16-byte AEAD tag'),
    hashLength: 32,
    forwardSecrecy: true,
    confidential: true,
    verdict: tx('O melhor do TLS 1.2: chaves efêmeras e cifra autenticada.', 'The best of TLS 1.2: ephemeral keys and authenticated encryption.'),
  },
  {
    id: 0xc030,
    name: 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
    version: '1.2',
    keyExchange: 'ECDHE',
    auth: 'RSA',
    mode: 'gcm',
    cipher: same('AES-256-GCM'),
    integrity: tx('Tag AEAD de 16 bytes', '16-byte AEAD tag'),
    hashLength: 48,
    forwardSecrecy: true,
    confidential: true,
    verdict: tx('Chaves efêmeras com certificados RSA, maiores: o handshake ocupa mais bytes.', 'Ephemeral keys with RSA certificates, which are larger: the handshake takes more bytes.'),
  },
  {
    id: 0x003c,
    name: 'TLS_RSA_WITH_AES_128_CBC_SHA256',
    version: '1.2',
    keyExchange: 'RSA',
    auth: 'RSA',
    mode: 'cbc',
    cipher: same('AES-128-CBC'),
    integrity: same('HMAC-SHA256'),
    hashLength: 32,
    forwardSecrecy: false,
    confidential: true,
    verdict: tx(
      'Suíte mínima exigida pela especificação Modbus/TCP Security. Sem sigilo futuro: quem gravar o tráfego e depois obtiver a chave privada do CLP decifra tudo.',
      'The minimum suite the Modbus/TCP Security specification requires. No forward secrecy: whoever records the traffic and later gets the PLC private key can decrypt it all.',
    ),
  },
  {
    id: 0x003b,
    name: 'TLS_RSA_WITH_NULL_SHA256',
    version: '1.2',
    keyExchange: 'RSA',
    auth: 'RSA',
    mode: 'null',
    cipher: tx('Nenhuma (NULL)', 'None (NULL)'),
    integrity: same('HMAC-SHA256'),
    hashLength: 32,
    forwardSecrecy: false,
    confidential: false,
    verdict: tx(
      'Só autenticação e integridade: o Modbus continua legível no fio, mas ninguém consegue forjar nem alterar um comando. Usada quando um IDS precisa inspecionar o tráfego.',
      'Authentication and integrity only: Modbus stays readable on the wire, but nobody can forge or alter a command. Used when an IDS has to inspect the traffic.',
    ),
  },
]

export const suiteById = (id: number): CipherSuite => SUITES.find((s) => s.id === id) ?? SUITES[0]
export const suitesFor = (version: TlsVersion): CipherSuite[] => SUITES.filter((s) => s.version === version)

const CONTENT = { ccs: 20, alert: 21, handshake: 22, data: 23 } as const
const CONTENT_NAMES: Record<number, string> = { 20: 'Change Cipher Spec', 21: 'Alert', 22: 'Handshake', 23: 'Application Data' }

const SIG_ECDSA = 0x0403
const SIG_RSA_PSS = 0x0804
const SIG_NAMES: Record<number, string> = { 0x0403: 'ecdsa_secp256r1_sha256', 0x0804: 'rsa_pss_rsae_sha256', 0x0401: 'rsa_pkcs1_sha256' }
const SIG_OFFER = [SIG_ECDSA, SIG_RSA_PSS, 0x0401]

const OPAQUE_NOTE = tx('Valor de exemplo: numa captura real estes bytes são outros.', 'Example value: in a real capture these bytes are different.')

/** One TLS record under construction, plus its plaintext when the record is encrypted. */
export interface TlsRecord {
  wire: LayerBuilder
  /** Name for packet lists. */
  label: string
  /** Decrypted content, for the viewer who holds the keys. */
  clear?: LayerBuilder
}

function record(group: Txt, type: number, body: LayerBuilder, label: string, clear?: LayerBuilder): TlsRecord {
  const b = new LayerBuilder('tls', 'TLS').setGroup(group)
  b.u8(tx('Tipo de conteúdo', 'Content type'), type, `${type} (${CONTENT_NAMES[type]})`)
  b.u16(
    tx('Versão do registro', 'Record version'),
    0x0303,
    '0x0303 (TLS 1.2)',
    tx('Fica em 0x0303 mesmo no TLS 1.3, por compatibilidade com equipamentos antigos no caminho.', 'Stays 0x0303 even in TLS 1.3, for compatibility with old equipment on the path.'),
  )
  b.u16(tx('Comprimento', 'Length'), body.length, `${body.length} bytes`)
  b.append(body)
  return { wire: b, label, clear }
}

function handshake(type: number, name: string, write: (b: LayerBuilder) => void): LayerBuilder {
  const body = new LayerBuilder('tls', 'TLS')
  write(body)
  const b = new LayerBuilder('tls', 'TLS')
  b.u8(tx('Tipo de mensagem', 'Handshake type'), type, `${type} (${name})`)
  b.u24(tx('Comprimento da mensagem', 'Message length'), body.length, `${body.length} bytes`)
  b.append(body)
  return b
}

function extension(b: LayerBuilder, type: number, name: string, data: number[], value: Txt | string, note?: Txt, flag?: 'example'): void {
  b.raw(
    tx(`Extensão ${name}`, `Extension ${name}`),
    [type >> 8, type & 0xff, data.length >> 8, data.length & 0xff, ...data],
    value,
    note,
    flag,
  )
}

const u16list = (values: number[]): number[] => values.flatMap((v) => [v >> 8, v & 0xff])

export interface TlsParty {
  /** Common name in the certificate. */
  cn: string
  /** Modbus role carried in the certificate, for clients. */
  role?: string
}

export interface TlsSession {
  suite: CipherSuite
  mutualAuth: boolean
  client: TlsParty
  server: TlsParty
  /** Label used to derive the example values. */
  seed: string
}

/** Wraps plaintext the way the negotiated suite protects a record. */
export class RecordProtection {
  private sequence = 0
  private rnd: (n: number) => Uint8Array

  constructor(
    private suite: CipherSuite,
    seed: string,
  ) {
    this.rnd = prng(seed)
  }

  /** `plain` is the inner content: its real bytes are written only if the suite does not encrypt. */
  protect(group: Txt, type: number, plain: LayerBuilder, label: string, plainName: Txt): TlsRecord {
    const s = this.suite
    const n = plain.length
    const body = new LayerBuilder('tls', 'TLS')
    const seq = this.sequence++
    const clear = new LayerBuilder('tls', 'TLS').setGroup(plainName).append(plain)
    const hidden = tx('Bytes cifrados: sem as chaves da sessão são indistinguíveis de ruído.', 'Encrypted bytes: without the session keys they look like noise.')
    if (s.mode === 'aead13') {
      body.raw(
        tx('Conteúdo cifrado', 'Encrypted content'),
        this.rnd(n + 1),
        tx(`${n + 1} bytes cifrados (${s.cipher.pt})`, `${n + 1} encrypted bytes (${s.cipher.en})`),
        tx(`${plainName.pt} e, no último byte, o tipo real do conteúdo. O tipo visível de fora é sempre Application Data.`, `${plainName.en} and, in the last byte, the real content type. The type visible from outside is always Application Data.`),
        'opaque',
      )
      body.raw(tx('Tag de autenticação', 'Authentication tag'), this.rnd(16), tx('16 bytes', '16 bytes'), tx('Prova que o registro não foi alterado e que veio de quem tem a chave.', 'Proves the record was not altered and came from someone holding the key.'), 'opaque')
      return record(group, CONTENT.data, body, label, clear)
    }
    if (s.mode === 'gcm') {
      body.raw(
        tx('Nonce explícito', 'Explicit nonce'),
        [0, 0, 0, 0, (seq >> 24) & 0xff, (seq >> 16) & 0xff, (seq >> 8) & 0xff, seq & 0xff],
        String(seq),
        tx('Contador que nunca se repete com a mesma chave. Vai em claro em cada registro.', 'A counter that never repeats under the same key. Sent in the clear in every record.'),
      )
      body.raw(tx('Conteúdo cifrado', 'Encrypted content'), this.rnd(n), tx(`${n} bytes cifrados (${s.cipher.pt})`, `${n} encrypted bytes (${s.cipher.en})`), tx(`${plainName.pt}. ${hidden.pt}`, `${plainName.en}. ${hidden.en}`), 'opaque')
      body.raw(tx('Tag de autenticação', 'Authentication tag'), this.rnd(16), tx('16 bytes', '16 bytes'), tx('Prova que o registro não foi alterado.', 'Proves the record was not altered.'), 'opaque')
      return record(group, type, body, label, clear)
    }
    if (s.mode === 'cbc') {
      const padded = Math.ceil((n + 32 + 1) / 16) * 16
      body.raw(tx('Vetor de inicialização (IV)', 'Initialization vector (IV)'), this.rnd(16), tx('16 bytes', '16 bytes'), tx('Novo e aleatório em cada registro.', 'Fresh and random in every record.'), 'opaque')
      body.raw(
        tx('Conteúdo cifrado', 'Encrypted content'),
        this.rnd(padded),
        tx(`${padded} bytes cifrados (${s.cipher.pt})`, `${padded} encrypted bytes (${s.cipher.en})`),
        tx(`${plainName.pt} (${n} bytes), HMAC-SHA256 (32 bytes) e enchimento até fechar blocos de 16 bytes.`, `${plainName.en} (${n} bytes), HMAC-SHA256 (32 bytes) and padding up to whole 16-byte blocks.`),
        'opaque',
      )
      return record(group, type, body, label, clear)
    }
    // NULL cipher: the content travels readable, followed by its MAC
    body.append(plain)
    body.raw(
      tx('HMAC-SHA256', 'HMAC-SHA256'),
      this.rnd(32),
      tx('32 bytes', '32 bytes'),
      tx('Calculado com uma chave da sessão sobre o conteúdo e o número de sequência. Qualquer alteração invalida o registro.', 'Computed with a session key over the content and the sequence number. Any change invalidates the record.'),
      'opaque',
    )
    return record(group, type, body, label)
  }
}

function certificate(rnd: (n: number) => Uint8Array, party: TlsParty, auth: 'RSA' | 'ECDSA', isClient: boolean): { bytes: Uint8Array; value: Txt; note: Txt } {
  const size = (auth === 'RSA' ? 860 : 540) + (isClient ? 40 : 0)
  const bytes = rnd(size)
  // a DER SEQUENCE header with the right length, so the blob starts the way a certificate does
  bytes.set([0x30, 0x82, (size - 4) >> 8, (size - 4) & 0xff])
  const key = auth === 'RSA' ? 'RSA 2048' : 'ECDSA P-256'
  return {
    bytes,
    value: same(`X.509 · CN=${party.cn} · ${key}`),
    note: isClient
      ? tx(
          `Assinado pela CA da planta. Traz a extensão de papel do Modbus Security (OID 1.3.6.1.4.1.50316.802.1) com o valor "${party.role}": é ela que diz o que este cliente pode fazer. Conteúdo de exemplo.`,
          `Signed by the plant CA. Carries the Modbus Security role extension (OID 1.3.6.1.4.1.50316.802.1) with the value "${party.role}": this is what says what the client may do. Example content.`,
        )
      : tx('Assinado pela CA da planta. O cliente confere a assinatura e o nome antes de confiar no CLP. Conteúdo de exemplo.', 'Signed by the plant CA. The client checks the signature and the name before trusting the PLC. Example content.'),
  }
}

const signatureOf = (auth: 'RSA' | 'ECDSA'): { alg: number; length: number } => (auth === 'RSA' ? { alg: SIG_RSA_PSS, length: 256 } : { alg: SIG_ECDSA, length: 71 })

export interface Flight {
  fromClient: boolean
  records: TlsRecord[]
}

export interface Handshake {
  flights: Flight[]
  /** Record protection for application data, one per direction. */
  clientWrite: RecordProtection
  serverWrite: RecordProtection
}

const G = {
  clientHello: same('Client Hello'),
  serverHello: same('Server Hello'),
  certificate: same('Certificate'),
  serverKeyExchange: same('Server Key Exchange'),
  certificateRequest: same('Certificate Request'),
  serverHelloDone: same('Server Hello Done'),
  clientKeyExchange: same('Client Key Exchange'),
  certificateVerify: same('Certificate Verify'),
  ccs: same('Change Cipher Spec'),
  finished: same('Finished'),
  encryptedExtensions: same('Encrypted Extensions'),
}

/** Builds every record of a full handshake for the session's suite. */
export function buildHandshake(session: TlsSession): Handshake {
  const { suite, mutualAuth } = session
  const rnd = prng(session.seed)
  const tls13 = suite.version === '1.3'
  const clientWrite = new RecordProtection(suite, session.seed + '/client')
  const serverWrite = new RecordProtection(suite, session.seed + '/server')
  const sessionId = tls13 ? rnd(32) : new Uint8Array(0)
  const offered = suitesFor(suite.version)
  const sig = signatureOf(suite.auth)

  const plain = (group: Txt, type: number, body: LayerBuilder): TlsRecord => record(group, type, body, group.en)

  const clientHello = handshake(1, 'Client Hello', (b) => {
    b.u16(tx('Versão', 'Version'), 0x0303, '0x0303 (TLS 1.2)', tls13 ? tx('Campo legado. A versão de verdade vai na extensão supported_versions.', 'Legacy field. The real version is in the supported_versions extension.') : undefined)
    b.raw(tx('Aleatório do cliente', 'Client random'), rnd(32), tx('32 bytes', '32 bytes'), tx('Entra no cálculo das chaves e impede a repetição de um handshake antigo.', 'Feeds the key calculation and stops an old handshake from being replayed.'), 'example')
    b.raw(tx('Identificador de sessão', 'Session ID'), [sessionId.length, ...sessionId], tx(`${sessionId.length} bytes`, `${sessionId.length} bytes`), tls13 ? tx('Sem função no TLS 1.3; preenchido só para parecer TLS 1.2 no caminho.', 'No function in TLS 1.3; filled only to look like TLS 1.2 on the path.') : undefined, tls13 ? 'example' : undefined)
    b.raw(
      tx('Suítes de cifra', 'Cipher suites'),
      [0, offered.length * 2, ...u16list(offered.map((s) => s.id))],
      tx(`${offered.length} oferecidas`, `${offered.length} offered`),
      same(offered.map((s) => `${hex0x(s.id, 4)} ${s.name}`).join(' · ')),
    )
    b.raw(tx('Compressão', 'Compression'), [1, 0], tx('nenhuma', 'none'))
    const ext = new LayerBuilder('tls', 'TLS')
    extension(ext, 0x000a, 'supported_groups', [0, 4, 0, 0x1d, 0, 0x17], 'x25519, secp256r1', tx('Curvas que o cliente aceita para a troca de chaves.', 'Curves the client accepts for the key exchange.'))
    extension(ext, 0x000d, 'signature_algorithms', [0, SIG_OFFER.length * 2, ...u16list(SIG_OFFER)], SIG_OFFER.map((s) => SIG_NAMES[s]).join(', '))
    if (tls13) {
      extension(ext, 0x002b, 'supported_versions', [2, 3, 4], 'TLS 1.3 (0x0304)', tx('É aqui que o cliente realmente pede TLS 1.3.', 'This is where the client really asks for TLS 1.3.'))
      extension(ext, 0x002d, 'psk_key_exchange_modes', [1, 1], 'psk_dhe_ke')
      extension(ext, 0x0033, 'key_share', [0, 36, 0, 0x1d, 0, 32, ...rnd(32)], tx('x25519, chave pública de 32 bytes', 'x25519, 32-byte public key'), tx('O cliente já manda sua metade da troca de chaves, o que economiza uma ida e volta.', 'The client already sends its half of the key exchange, which saves a round trip.'), 'example')
    } else {
      extension(ext, 0x000b, 'ec_point_formats', [1, 0], 'uncompressed')
      extension(ext, 0x0017, 'extended_master_secret', [], tx('presente', 'present'), tx('Amarra as chaves a este handshake específico.', 'Ties the keys to this specific handshake.'))
      extension(ext, 0xff01, 'renegotiation_info', [0], tx('vazia', 'empty'))
    }
    b.u16(tx('Comprimento das extensões', 'Extensions length'), ext.length, `${ext.length} bytes`)
    b.append(ext)
  })

  const serverHello = handshake(2, 'Server Hello', (b) => {
    b.u16(tx('Versão', 'Version'), 0x0303, '0x0303 (TLS 1.2)')
    b.raw(tx('Aleatório do servidor', 'Server random'), rnd(32), tx('32 bytes', '32 bytes'), OPAQUE_NOTE, 'example')
    b.raw(tx('Identificador de sessão', 'Session ID'), [sessionId.length, ...sessionId], tx(`${sessionId.length} bytes`, `${sessionId.length} bytes`), tls13 ? tx('Cópia do que o cliente mandou.', 'A copy of what the client sent.') : undefined, tls13 ? 'example' : undefined)
    b.u16(tx('Suíte escolhida', 'Chosen cipher suite'), suite.id, `${hex0x(suite.id, 4)} ${suite.name}`, tx('O servidor escolhe uma entre as que o cliente ofereceu.', 'The server picks one of those the client offered.'))
    b.u8(tx('Compressão', 'Compression'), 0, tx('nenhuma', 'none'))
    const ext = new LayerBuilder('tls', 'TLS')
    if (tls13) {
      extension(ext, 0x002b, 'supported_versions', [3, 4], 'TLS 1.3 (0x0304)')
      extension(ext, 0x0033, 'key_share', [0, 0x1d, 0, 32, ...rnd(32)], tx('x25519, chave pública de 32 bytes', 'x25519, 32-byte public key'), tx('A metade do servidor. A partir daqui os dois lados já calculam as chaves e tudo passa a ir cifrado.', "The server's half. From here both sides can compute the keys and everything is encrypted."), 'example')
    } else {
      extension(ext, 0xff01, 'renegotiation_info', [0], tx('vazia', 'empty'))
      extension(ext, 0x0017, 'extended_master_secret', [], tx('presente', 'present'))
      if (suite.keyExchange === 'ECDHE') extension(ext, 0x000b, 'ec_point_formats', [1, 0], 'uncompressed')
    }
    b.u16(tx('Comprimento das extensões', 'Extensions length'), ext.length, `${ext.length} bytes`)
    b.append(ext)
  })

  const certificateMessage = (party: TlsParty, isClient: boolean): LayerBuilder =>
    handshake(11, 'Certificate', (b) => {
      const cert = certificate(rnd, party, suite.auth, isClient)
      if (tls13) b.u8(tx('Contexto do pedido', 'Request context'), 0, tx('vazio', 'empty'))
      b.u24(tx('Comprimento da lista', 'List length'), cert.bytes.length + 3 + (tls13 ? 2 : 0), `${cert.bytes.length + 3 + (tls13 ? 2 : 0)} bytes`)
      b.u24(tx('Comprimento do certificado', 'Certificate length'), cert.bytes.length, `${cert.bytes.length} bytes`)
      b.raw(isClient ? tx('Certificado do cliente', 'Client certificate') : tx('Certificado do CLP', 'PLC certificate'), cert.bytes, cert.value, cert.note, 'opaque')
      if (tls13) b.u16(tx('Extensões do certificado', 'Certificate extensions'), 0, tx('nenhuma', 'none'))
    })

  const certificateVerify = (who: Txt): LayerBuilder =>
    handshake(15, 'Certificate Verify', (b) => {
      b.u16(tx('Algoritmo de assinatura', 'Signature algorithm'), sig.alg, `${hex0x(sig.alg, 4)} ${SIG_NAMES[sig.alg]}`)
      b.u16(tx('Comprimento da assinatura', 'Signature length'), sig.length, `${sig.length} bytes`)
      b.raw(
        tx('Assinatura', 'Signature'),
        rnd(sig.length),
        tx(`${sig.length} bytes`, `${sig.length} bytes`),
        tx(`Assinatura de todo o handshake até aqui, feita com a chave privada ${who.pt}. Prova que quem mandou o certificado é dono dele.`, `A signature over the whole handshake so far, made with the private key ${who.en}. Proves that whoever sent the certificate owns it.`),
        'opaque',
      )
    })

  const finished = (): LayerBuilder =>
    handshake(20, 'Finished', (b) => {
      const n = tls13 ? suite.hashLength : 12
      b.raw(tx('Dados de verificação', 'Verify data'), rnd(n), tx(`${n} bytes`, `${n} bytes`), tx('Resumo de todo o handshake, calculado com as chaves novas. Se alguém mexeu em qualquer mensagem, os dois lados não batem.', 'A digest of the whole handshake, computed with the new keys. If anyone tampered with any message, the two sides will not match.'), 'opaque')
    })

  const ccs = (): TlsRecord => {
    const body = new LayerBuilder('tls', 'TLS')
    body.u8(tx('Mensagem', 'Message'), 1, '1', tls13 ? tx('Sem função no TLS 1.3; enviada só por compatibilidade.', 'No function in TLS 1.3; sent only for compatibility.') : tx('Aviso: daqui em diante este lado usa as chaves negociadas.', 'Notice: from here on this side uses the negotiated keys.'))
    return plain(G.ccs, CONTENT.ccs, body)
  }

  if (tls13) {
    const certificateRequest = handshake(13, 'Certificate Request', (b) => {
      b.u8(tx('Contexto do pedido', 'Request context'), 0, tx('vazio', 'empty'))
      const ext = new LayerBuilder('tls', 'TLS')
      extension(ext, 0x000d, 'signature_algorithms', [0, SIG_OFFER.length * 2, ...u16list(SIG_OFFER)], SIG_OFFER.map((s) => SIG_NAMES[s]).join(', '))
      b.u16(tx('Comprimento das extensões', 'Extensions length'), ext.length, `${ext.length} bytes`)
      b.append(ext)
    })
    const encryptedExtensions = handshake(8, 'Encrypted Extensions', (b) => {
      b.u16(tx('Comprimento das extensões', 'Extensions length'), 0, tx('nenhuma', 'none'))
    })
    const hs = (w: RecordProtection, group: Txt, body: LayerBuilder): TlsRecord =>
      w.protect(tx(`${group.pt} (cifrado)`, `${group.en} (encrypted)`), CONTENT.handshake, body, group.en, group)
    return {
      clientWrite,
      serverWrite,
      flights: [
        { fromClient: true, records: [plain(G.clientHello, CONTENT.handshake, clientHello)] },
        {
          fromClient: false,
          records: [
            plain(G.serverHello, CONTENT.handshake, serverHello),
            ccs(),
            hs(serverWrite, G.encryptedExtensions, encryptedExtensions),
            ...(mutualAuth ? [hs(serverWrite, G.certificateRequest, certificateRequest)] : []),
            hs(serverWrite, G.certificate, certificateMessage(session.server, false)),
            hs(serverWrite, G.certificateVerify, certificateVerify(tx('do CLP', 'of the PLC'))),
            hs(serverWrite, G.finished, finished()),
          ],
        },
        {
          fromClient: true,
          records: [
            ccs(),
            ...(mutualAuth
              ? [hs(clientWrite, G.certificate, certificateMessage(session.client, true)), hs(clientWrite, G.certificateVerify, certificateVerify(tx('do cliente', 'of the client')))]
              : []),
            hs(clientWrite, G.finished, finished()),
          ],
        },
      ],
    }
  }

  // TLS 1.2
  const serverKeyExchange = handshake(12, 'Server Key Exchange', (b) => {
    b.u8(tx('Tipo de curva', 'Curve type'), 3, '3 (named_curve)')
    b.u16(tx('Curva', 'Named curve'), 0x1d, '0x001d (x25519)')
    b.raw(tx('Chave pública efêmera', 'Ephemeral public key'), [32, ...rnd(32)], tx('32 bytes', '32 bytes'), tx('Gerada só para esta conexão e descartada depois: é o que dá sigilo futuro.', 'Generated for this connection only and thrown away afterwards: this is what gives forward secrecy.'), 'example')
    b.u16(tx('Algoritmo de assinatura', 'Signature algorithm'), sig.alg, `${hex0x(sig.alg, 4)} ${SIG_NAMES[sig.alg]}`)
    b.u16(tx('Comprimento da assinatura', 'Signature length'), sig.length, `${sig.length} bytes`)
    b.raw(tx('Assinatura', 'Signature'), rnd(sig.length), tx(`${sig.length} bytes`, `${sig.length} bytes`), tx('O CLP assina a chave efêmera com a chave do certificado, para o cliente saber que ela é mesmo dele.', 'The PLC signs the ephemeral key with its certificate key, so the client knows it really is its own.'), 'opaque')
  })
  const certificateRequest = handshake(13, 'Certificate Request', (b) => {
    b.raw(tx('Tipos de certificado', 'Certificate types'), [2, 1, 64], 'rsa_sign, ecdsa_sign')
    b.raw(tx('Algoritmos de assinatura', 'Signature algorithms'), [0, SIG_OFFER.length * 2, ...u16list(SIG_OFFER)], SIG_OFFER.map((s) => SIG_NAMES[s]).join(', '))
    b.u16(tx('Autoridades aceitas', 'Accepted authorities'), 0, tx('lista vazia', 'empty list'), tx('O CLP pede um certificado ao cliente: sem ele, não há conexão.', 'The PLC asks the client for a certificate: without one there is no connection.'))
  })
  const serverHelloDone = handshake(14, 'Server Hello Done', () => {})
  const clientKeyExchange = handshake(16, 'Client Key Exchange', (b) => {
    if (suite.keyExchange === 'ECDHE') {
      b.raw(tx('Chave pública efêmera', 'Ephemeral public key'), [32, ...rnd(32)], tx('32 bytes', '32 bytes'), tx('A metade do cliente na troca de chaves.', "The client's half of the key exchange."), 'example')
    } else {
      b.u16(tx('Comprimento', 'Length'), 256, '256 bytes')
      b.raw(
        tx('Pré-segredo mestre cifrado', 'Encrypted premaster secret'),
        rnd(256),
        tx('256 bytes', '256 bytes'),
        tx('O segredo da sessão, cifrado com a chave pública RSA do CLP. Quem um dia tiver a chave privada do CLP decifra este campo e, com ele, toda a conversa gravada.', "The session secret, encrypted with the PLC's RSA public key. Whoever one day holds the PLC private key can decrypt this field and, with it, the whole recorded conversation."),
        'opaque',
      )
    }
  })

  return {
    clientWrite,
    serverWrite,
    flights: [
      { fromClient: true, records: [plain(G.clientHello, CONTENT.handshake, clientHello)] },
      {
        fromClient: false,
        records: [
          plain(G.serverHello, CONTENT.handshake, serverHello),
          plain(G.certificate, CONTENT.handshake, certificateMessage(session.server, false)),
          ...(suite.keyExchange === 'ECDHE' ? [plain(G.serverKeyExchange, CONTENT.handshake, serverKeyExchange)] : []),
          ...(mutualAuth ? [plain(G.certificateRequest, CONTENT.handshake, certificateRequest)] : []),
          plain(G.serverHelloDone, CONTENT.handshake, serverHelloDone),
        ],
      },
      {
        fromClient: true,
        records: [
          ...(mutualAuth ? [plain(G.certificate, CONTENT.handshake, certificateMessage(session.client, true))] : []),
          plain(G.clientKeyExchange, CONTENT.handshake, clientKeyExchange),
          ...(mutualAuth ? [plain(G.certificateVerify, CONTENT.handshake, certificateVerify(tx('do cliente', 'of the client')))] : []),
          ccs(),
          clientWrite.protect(tx('Finished (protegido)', 'Finished (protected)'), CONTENT.handshake, finished(), 'Finished', G.finished),
        ],
      },
      {
        fromClient: false,
        records: [ccs(), serverWrite.protect(tx('Finished (protegido)', 'Finished (protected)'), CONTENT.handshake, finished(), 'Finished', G.finished)],
      },
    ],
  }
}

/** Largest TCP payload on an Ethernet link without TCP options. */
export const MSS = 1460

/** Groups whole records into TCP segments, never splitting a record. */
export function packRecords(records: TlsRecord[], mss = MSS): TlsRecord[][] {
  const segments: TlsRecord[][] = []
  let size = 0
  for (const r of records) {
    if (!segments.length || size + r.wire.length > mss) {
      segments.push([])
      size = 0
    }
    segments[segments.length - 1].push(r)
    size += r.wire.length
  }
  return segments
}

/** Turns the records of one TCP segment into the TLS layer, plus its decrypted view if any record is encrypted. */
export function tlsLayer(records: TlsRecord[], version: TlsVersion): { layer: Layer; clear?: Layer } {
  const title = `TLS ${version}`
  const wire = new LayerBuilder('tls', title)
  const clear = new LayerBuilder('tls', title)
  let any = false
  for (const r of records) {
    wire.append(r.wire)
    if (r.clear) {
      clear.append(r.clear)
      any = true
    }
  }
  const label = records.map((r) => r.label).join(', ')
  return { layer: wire.build(same(label)), clear: any ? clear.build(same(label)) : undefined }
}

/** Application data for the negotiated suite. `content` is the protocol layer that rides inside. */
export function applicationData(w: RecordProtection, content: Layer, name: Txt): TlsRecord {
  const plain = new LayerBuilder('tls', 'TLS')
  for (const f of content.fields) plain.raw(f.name, content.bytes.subarray(f.offset, f.offset + f.length), f.value, f.note, f.flag)
  return w.protect(same('Application Data'), CONTENT.data, plain, 'Application Data', name)
}
