import { same, tx, type EventKind, type Frame, type Lesson, type PacketEvent, type ProcessValue, type SecurityOptions, type Step, type Txt } from '../core/types'
import { ACK, PSH, RST, SYN, TcpConnection, type Host } from '../protocols/net'
import { exceptionResponse, modbusTcp, readHoldingRegistersRequest, readHoldingRegistersResponse, writeSingleCoil, writeSingleRegister, type Pdu } from '../protocols/modbus'
import { applicationData, buildHandshake, packRecords, suiteById, tlsLayer, type Handshake } from '../protocols/tls'

const SCADA: Host = { ip: '192.168.1.10', mac: '02:00:5e:10:00:10', ttl: 128 }
const PLC: Host = { ip: '192.168.1.20', mac: '02:00:5e:10:00:20', ttl: 64 }
const INTRUDER: Host = { ip: '192.168.1.66', mac: '02:00:5e:10:00:66', ttl: 64 }

const PUMP_ON: ProcessValue = { state: 'on', text: tx('Ligada', 'Running') }
const PUMP_OFF: ProcessValue = { state: 'off', text: tx('Parada', 'Stopped') }

export function buildModbusTcp(sec: SecurityOptions): Lesson {
  const secure = sec.enabled
  const suite = suiteById(sec.suite)
  const port = secure ? 802 : 502
  const tlsName = `TLSv${suite.version}`
  const events: PacketEvent[] = []

  const add = (step: number, t: number, from: string, to: string, kind: EventKind, proto: string, badge: string, info: Txt, frame: Frame, extra: Partial<PacketEvent> = {}): void => {
    events.push({ no: events.length + 1, t, from, to, path: [from, 'switch', to], proto, info, badge, kind, step, frame, ...extra })
  }

  // ── the engineer's connection ──────────────────────────────────────────
  const conn = new TcpConnection(SCADA, 51874, 0x6a5a2d61, PLC, port, 0x1cf2a4d8)
  const tcpStep = (c: TcpConnection, step: number, t: number, client: string, fromClient: boolean, flags: number, badge: string, kind: EventKind = 'tcp'): void => {
    const { frame, info } = c.segment(fromClient, flags)
    add(step, t, fromClient ? client : 'plc', fromClient ? 'plc' : client, kind, 'TCP', badge, same(info), frame)
  }
  tcpStep(conn, 0, 0, 'scada', true, SYN, 'SYN')
  tcpStep(conn, 0, 0.0006, 'scada', false, SYN | ACK, 'SYN, ACK')
  tcpStep(conn, 0, 0.0008, 'scada', true, ACK, 'ACK')

  let hs: Handshake | undefined
  let step = 1
  if (secure) {
    hs = buildHandshake({
      suite,
      mutualAuth: sec.mutualAuth,
      client: { cn: 'scada-eng-01', role: 'Operator' },
      server: { cn: 'clp-bomba-01' },
      seed: `modbus/${suite.id}/${sec.mutualAuth}`,
    })
    let t = 0.002
    for (const flight of hs.flights) {
      for (const records of packRecords(flight.records)) {
        const { layer, clear } = tlsLayer(records, suite.version)
        const { frame } = conn.segment(flight.fromClient, PSH | ACK, [layer], clear ? [clear] : undefined)
        const label = records.map((r) => r.label).join(', ')
        const short = records.length > 1 ? `${records[0].label} +${records.length - 1}` : records[0].label
        add(step, t, flight.fromClient ? 'scada' : 'plc', flight.fromClient ? 'plc' : 'scada', 'tls', tlsName, short, same(label), frame)
        t += 0.004
      }
    }
    step++
  }

  let transaction = 0
  /** One Modbus request and its answer, wrapped in TLS when security is on. */
  const exchange = (c: TcpConnection, client: string, at: number, request: Pdu, response: Pdu, o: { attack?: boolean; effects?: Record<string, ProcessValue> } = {}): void => {
    transaction++
    const send = (fromClient: boolean, pdu: Pdu, t: number, effects?: Record<string, ProcessValue>): void => {
      const modbus = modbusTcp(transaction, 1, pdu, fromClient)
      const clearInfo = same(`${fromClient ? 'Query' : 'Response'}: Trans: ${transaction}; Unit: 1, ${pdu.label}`)
      const from = fromClient ? client : 'plc'
      const to = fromClient ? 'plc' : client
      const kind: EventKind = o.attack ? 'attack' : fromClient ? 'request' : 'response'
      const badge = pdu.functionCode & 0x80 ? 'EXC' : `FC ${pdu.functionCode}`
      if (hs) {
        const rec = applicationData(fromClient ? hs.clientWrite : hs.serverWrite, modbus, same('Modbus/TCP'))
        const { layer } = tlsLayer([rec], suite.version)
        const { frame } = c.segment(fromClient, PSH | ACK, [layer], [modbus])
        add(step, t, from, to, kind, tlsName, suite.confidential ? '🔒' : badge, suite.confidential ? same('Application Data') : clearInfo, frame, { infoClear: clearInfo, effects })
      } else {
        const { frame } = c.segment(fromClient, PSH | ACK, [modbus])
        add(step, t, from, to, kind, 'Modbus/TCP', badge, clearInfo, frame, { effects })
      }
    }
    send(true, request, at)
    send(false, response, at + 0.003, o.effects)
  }

  // read four registers
  exchange(
    conn,
    'scada',
    1,
    readHoldingRegistersRequest(0, 4),
    readHoldingRegistersResponse(0, [
      { value: 734, meaning: tx('Nível do reservatório: 73,4 %. A escala ×0,1 está só na documentação do CLP.', 'Tank level: 73.4 %. The ×0.1 scale exists only in the PLC documentation.') },
      { value: 412, meaning: tx('Pressão de recalque: 4,12 bar (×0,01).', 'Discharge pressure: 4.12 bar (×0.01).') },
      { value: 1250, meaning: tx('Vazão: 125,0 m³/h (×0,1).', 'Flow: 125.0 m³/h (×0.1).') },
      { value: 600, meaning: tx('Setpoint de nível: 60,0 %.', 'Level setpoint: 60.0 %.') },
    ]),
  )
  step++
  // write the setpoint
  const setpoint = writeSingleRegister(3, 650, tx('Novo setpoint de nível: 65,0 %.', 'New level setpoint: 65.0 %.'))
  exchange(conn, 'scada', 3, setpoint, setpoint, { effects: { setpoint: { text: tx('Setpoint 65,0 %', 'Setpoint 65.0 %') } } })
  step++
  // start the pump
  const start = writeSingleCoil(0, true, tx('A bobina 0 comanda a bomba 1.', 'Coil 0 drives pump 1.'))
  exchange(conn, 'scada', 5, start, start, { effects: { pump: PUMP_ON } })
  step++
  // a register that does not exist
  exchange(conn, 'scada', 7, readHoldingRegistersRequest(100, 2), exceptionResponse(3, 2))
  step++

  // ── someone else on the plant network ──────────────────────────────────
  const rogue = new TcpConnection(INTRUDER, 40112, 0x2b0c77e1, PLC, 502, 0x51d3e890)
  if (secure) {
    tcpStep(rogue, step, 12, 'intruder', true, SYN, 'SYN', 'attack')
    tcpStep(rogue, step, 12.0005, 'intruder', false, RST | ACK, 'RST', 'reject')
  } else {
    tcpStep(rogue, step, 12, 'intruder', true, SYN, 'SYN', 'attack')
    tcpStep(rogue, step, 12.0006, 'intruder', false, SYN | ACK, 'SYN, ACK')
    tcpStep(rogue, step, 12.0008, 'intruder', true, ACK, 'ACK', 'attack')
    const stop = writeSingleCoil(0, false, tx('A bobina 0 comanda a bomba 1.', 'Coil 0 drives pump 1.'))
    exchange(rogue, 'intruder', 12.4, stop, stop, { attack: true, effects: { pump: PUMP_OFF } })
  }

  return {
    id: 'modbus-tcp',
    name: 'Modbus TCP',
    tagline: tx('Controle industrial sobre TCP', 'Industrial control over TCP'),
    headline: secure ? tx('Modbus/TCP Security: o mesmo Modbus dentro de TLS', 'Modbus/TCP Security: the same Modbus inside TLS') : tx('Modbus/TCP: registradores e bobinas pela rede', 'Modbus/TCP: registers and coils over the network'),
    overview: secure
      ? tx(
          'O Modbus/TCP Security não muda o Modbus: ele coloca as mesmas mensagens dentro de uma conexão TLS, na porta 802. O CLP e o cliente se apresentam com certificados X.509, e o certificado do cliente diz qual é o seu papel. Só depois disso o primeiro pedido Modbus é aceito.',
          'Modbus/TCP Security does not change Modbus: it puts the same messages inside a TLS connection, on port 802. The PLC and the client present X.509 certificates, and the client certificate states its role. Only then is the first Modbus request accepted.',
        )
      : tx(
          'O Modbus é um dos protocolos mais antigos e mais usados na automação: CLPs, inversores, medidores e sensores falam Modbus. Um cliente lê e escreve registradores de 16 bits e bobinas de um bit, identificados por número. O Modbus/TCP leva essas mensagens pela porta 502, sem login e sem cifra.',
          'Modbus is one of the oldest and most widely used protocols in automation: PLCs, drives, meters and sensors speak it. A client reads and writes 16-bit registers and one-bit coils, identified by number. Modbus/TCP carries these messages over port 502, with no login and no encryption.',
        ),
    facts: [
      [tx('Camada', 'Layer'), tx('Aplicação (7)', 'Application (7)')],
      [tx('Porta', 'Port'), same(`TCP ${port}`)],
      [tx('Desde', 'Since'), secure ? tx('2018 (Modbus Security)', '2018 (Modbus Security)') : tx('1979, pela Modicon', '1979, by Modicon')],
      [tx('Dados', 'Data'), tx('Registradores de 16 bits, bobinas', '16-bit registers, coils')],
      [tx('Segurança', 'Security'), secure ? (sec.mutualAuth ? same(`TLS ${suite.version} · mTLS`) : tx(`TLS ${suite.version} · só o servidor`, `TLS ${suite.version} · server only`)) : tx('Nenhuma', 'None')],
      [tx('Definido em', 'Defined in'), secure ? same('MB-TCP-Security v21') : same('Modbus Application Protocol v1.1b3')],
    ],
    levels: [
      { level: 2, name: tx('Nível 2 · Supervisão', 'Level 2 · Supervision') },
      { level: 1, name: tx('Nível 1 · Controle', 'Level 1 · Control') },
      { level: 0, name: tx('Nível 0 · Processo', 'Level 0 · Process') },
    ],
    nodes: [
      { id: 'scada', name: tx('Estação SCADA', 'SCADA station'), sub: same(SCADA.ip), level: 2, x: 0.8, y: 0.9, shape: 'workstation' },
      { id: 'switch', name: tx('Switch da planta', 'Plant switch'), sub: tx('8 portas', '8 ports'), level: 2, x: 3.5, y: 2.1, shape: 'switch' },
      { id: 'intruder', name: tx('Notebook desconhecido', 'Unknown laptop'), sub: same(INTRUDER.ip), level: 2, x: 6.2, y: 0.8, shape: 'laptop', hostile: true },
      { id: 'plc', name: tx('CLP', 'PLC'), sub: same(PLC.ip), level: 1, x: 3.5, y: 1.5, shape: 'plc' },
      { id: 'tank', name: tx('Reservatório', 'Tank'), level: 0, x: 1.8, y: 0.8, shape: 'tank', processKey: 'setpoint' },
      { id: 'pump', name: tx('Bomba 1', 'Pump 1'), level: 0, x: 5.2, y: 2.1, shape: 'pump', processKey: 'pump' },
    ],
    links: [
      { a: 'scada', b: 'switch', medium: 'ethernet' },
      { a: 'intruder', b: 'switch', medium: 'ethernet' },
      { a: 'switch', b: 'plc', medium: 'ethernet' },
      { a: 'plc', b: 'tank', medium: 'hardwired', label: same('4–20 mA') },
      { a: 'plc', b: 'pump', medium: 'hardwired', label: tx('saída digital', 'digital output') },
    ],
    process: { pump: PUMP_OFF, setpoint: { text: tx('Setpoint 60,0 %', 'Setpoint 60.0 %') } },
    steps: buildSteps(sec),
    events,
    note: tx('ACKs de dados não são mostrados', 'Data ACKs are not shown'),
  }
}

function buildSteps(sec: SecurityOptions): Step[] {
  const secure = sec.enabled
  const suite = suiteById(sec.suite)
  const steps: Step[] = []

  steps.push({
    title: tx(`Porta ${secure ? 802 : 502}`, `Port ${secure ? 802 : 502}`),
    subtitle: tx('Uma conexão TCP com o CLP', 'A TCP connection to the PLC'),
    body: secure
      ? tx(
          'O CLP comanda uma pequena estação de bombeamento. Com o Modbus Security ligado ele deixa de atender na porta 502 e passa a escutar na 802, reservada para Modbus sobre TLS. O começo é o de sempre: três segmentos TCP abrem a conexão.',
          'The PLC runs a small pumping station. With Modbus Security on it stops answering on port 502 and listens on 802, reserved for Modbus over TLS. It starts as usual: three TCP segments open the connection.',
        )
      : tx(
          'O CLP comanda uma pequena estação de bombeamento: lê os sensores e liga as bombas. A estação SCADA, na mesma rede, fala Modbus/TCP com ele, então abre uma conexão TCP na porta 502. Em Modbus, a estação é o cliente e o CLP é o servidor.',
          'The PLC runs a small pumping station: it reads the sensors and switches the pumps. The SCADA station, on the same network, talks Modbus/TCP to it, so it opens a TCP connection to port 502. In Modbus terms the station is the client and the PLC the server.',
        ),
    facts: [
      [tx('Cliente', 'Client'), same(`${SCADA.ip}:51874`)],
      [tx('Servidor', 'Server'), same(`${PLC.ip}:${secure ? 802 : 502}`)],
      [tx('Papéis', 'Roles'), tx('O cliente pergunta, o servidor responde', 'The client asks, the server answers')],
    ],
  })

  if (secure) {
    const tls13 = suite.version === '1.3'
    steps.push({
      title: tx('Handshake TLS', 'TLS handshake'),
      subtitle: tx('Certificados e chaves da sessão', 'Certificates and session keys'),
      body: tx(
        (tls13
          ? 'No TLS 1.3 o cliente já manda sua metade da troca de chaves no Client Hello. O CLP responde com a sua e, a partir do Server Hello, tudo vai cifrado, inclusive os certificados. '
          : suite.keyExchange === 'ECDHE'
            ? 'No TLS 1.2 os certificados passam em claro. O CLP envia uma chave efêmera assinada, o cliente envia a sua, e os dois derivam as chaves da sessão. '
            : 'No TLS 1.2 com troca RSA os certificados passam em claro, e o cliente cifra o segredo da sessão com a chave pública do CLP. Não há chaves efêmeras. ') +
          (sec.mutualAuth
            ? 'O CLP também exige um certificado do cliente, e é nele que está o papel ("Operator") que autoriza cada função Modbus.'
            : 'Aqui só o CLP se identifica. A especificação Modbus Security exige autenticação mútua: sem certificado de cliente, o CLP não sabe quem está comandando.'),
        (tls13
          ? 'In TLS 1.3 the client already sends its half of the key exchange in the Client Hello. The PLC answers with its own and, from the Server Hello on, everything is encrypted, certificates included. '
          : suite.keyExchange === 'ECDHE'
            ? 'In TLS 1.2 the certificates travel in the clear. The PLC sends a signed ephemeral key, the client sends its own, and both derive the session keys. '
            : 'In TLS 1.2 with RSA key exchange the certificates travel in the clear, and the client encrypts the session secret with the PLC public key. There are no ephemeral keys. ') +
          (sec.mutualAuth
            ? 'The PLC also demands a certificate from the client, and that certificate carries the role ("Operator") that authorises each Modbus function.'
            : 'Here only the PLC identifies itself. The Modbus Security specification requires mutual authentication: without a client certificate the PLC does not know who is giving orders.'),
      ),
      facts: [
        [tx('Versão', 'Version'), same(`TLS ${suite.version}`)],
        [tx('Suíte', 'Suite'), same(suite.name)],
        [tx('Troca de chaves', 'Key exchange'), same(suite.keyExchange === 'ECDHE' ? 'ECDHE (x25519)' : 'RSA')],
        [tx('Certificados', 'Certificates'), same(suite.auth === 'RSA' ? 'RSA 2048' : 'ECDSA P-256')],
        [tx('Sigilo futuro', 'Forward secrecy'), suite.forwardSecrecy ? tx('Sim', 'Yes') : tx('Não', 'No')],
      ],
    })
  }

  const wrap = (pt: string, en: string): Txt => {
    if (!secure) return tx(pt, en)
    return suite.confidential
      ? tx(`${pt} No fio, isso é um registro TLS de Application Data: troque a vista para "decifrado" para ver o Modbus lá dentro.`, `${en} On the wire this is a TLS Application Data record: switch the view to "decrypted" to see the Modbus inside.`)
      : tx(`${pt} Com a cifra NULL o Modbus continua legível no fio, seguido de um HMAC que impede qualquer alteração.`, `${en} With the NULL cipher Modbus stays readable on the wire, followed by an HMAC that prevents any change.`)
  }

  steps.push({
    title: tx('Ler registradores', 'Read registers'),
    subtitle: tx('Função 3: quatro números', 'Function 3: four numbers'),
    body: wrap(
      'A estação pede quatro registradores de retenção a partir do endereço 0. A resposta traz quatro números de 16 bits e mais nada: nome, unidade e escala de cada um estão só na documentação do CLP.',
      'The station asks for four holding registers starting at address 0. The answer carries four 16-bit numbers and nothing else: the name, unit and scale of each one exist only in the PLC documentation.',
    ),
    facts: [
      [tx('Função', 'Function'), same('3 · Read Holding Registers')],
      [tx('Endereços', 'Addresses'), same('0 – 3')],
      [tx('Valores', 'Values'), same('734 · 412 · 1250 · 600')],
    ],
  })
  steps.push({
    title: tx('Escrever um setpoint', 'Write a setpoint'),
    subtitle: tx('Função 6: um registrador', 'Function 6: one register'),
    body: wrap(
      'O operador muda o setpoint de nível de 60,0 % para 65,0 %: a estação escreve 650 no registrador 3. O CLP confirma devolvendo o mesmo pedido, byte por byte.',
      'The operator changes the level setpoint from 60.0 % to 65.0 %: the station writes 650 to register 3. The PLC confirms by echoing the request, byte for byte.',
    ),
    facts: [
      [tx('Função', 'Function'), same('6 · Write Single Register')],
      [tx('Registrador', 'Register'), same('3')],
      [tx('Valor', 'Value'), same('650 (0x028A)')],
    ],
  })
  steps.push({
    title: tx('Ligar a bomba', 'Start the pump'),
    subtitle: tx('Função 5: uma bobina', 'Function 5: a coil'),
    body: wrap(
      'Bobinas são bits de liga/desliga. Escrever 0xFF00 na bobina 0 liga a bomba 1. Assim que o CLP aceita o comando, a saída digital fecha e a bomba parte: uma mensagem de 12 bytes move um equipamento físico.',
      'Coils are on/off bits. Writing 0xFF00 to coil 0 starts pump 1. As soon as the PLC accepts the command, the digital output closes and the pump starts: a 12-byte message moves a physical machine.',
    ),
    facts: [
      [tx('Função', 'Function'), same('5 · Write Single Coil')],
      [tx('Bobina', 'Coil'), same('0')],
      [tx('Valor', 'Value'), tx('0xFF00 (ligar)', '0xFF00 (on)')],
    ],
  })
  steps.push({
    title: tx('Uma exceção', 'An exception'),
    subtitle: tx('Registrador inexistente', 'No such register'),
    body: wrap(
      'A estação pede o registrador 100, que este CLP não tem. Em vez dos dados, o CLP devolve o código de função com o bit mais alto ligado (3 vira 131) e um código de exceção: 2, endereço ilegal.',
      'The station asks for register 100, which this PLC does not have. Instead of data, the PLC returns the function code with its top bit set (3 becomes 131) and an exception code: 2, illegal data address.',
    ),
    facts: [
      [tx('Função na resposta', 'Function in the answer'), same('131 (0x83)')],
      [tx('Exceção', 'Exception'), same('2 · Illegal data address')],
    ],
  })
  steps.push(
    secure
      ? {
          title: tx('Porta fechada', 'Closed door'),
          subtitle: tx('O intruso fica de fora', 'The intruder stays out'),
          body: tx(
            `Um notebook desconhecido na mesma rede tenta a porta 502. O CLP já não atende ali e responde com RST. Na porta 802 ele ${sec.mutualAuth ? 'precisaria de um certificado assinado pela CA da planta, com um papel que permita escrever bobinas' : 'ainda conseguiria abrir uma sessão TLS, porque sem autenticação mútua o CLP não confere quem é o cliente'}.${suite.confidential ? ' E o tráfego que ele captura da estação SCADA é ilegível.' : ' O tráfego da estação SCADA continua legível para ele, mas não pode ser alterado nem repetido.'}`,
            `An unknown laptop on the same network tries port 502. The PLC no longer answers there and replies with RST. On port 802 it ${sec.mutualAuth ? 'would need a certificate signed by the plant CA, with a role that allows writing coils' : 'could still open a TLS session, because without mutual authentication the PLC does not check who the client is'}.${suite.confidential ? ' And the traffic it captures from the SCADA station is unreadable.' : ' The SCADA station traffic is still readable to it, but cannot be altered or replayed.'}`,
          ),
          facts: [
            [tx('Tentativa', 'Attempt'), same(`${INTRUDER.ip} → ${PLC.ip}:502`)],
            [tx('Resposta', 'Answer'), same('RST, ACK')],
            [tx('Autenticação do cliente', 'Client authentication'), sec.mutualAuth ? tx('Certificado com papel', 'Certificate with role') : tx('Nenhuma', 'None')],
          ],
        }
      : {
          title: tx('Sem segurança', 'No security'),
          subtitle: tx('Qualquer um que alcance a porta', 'Anyone who can reach the port'),
          body: tx(
            'Um notebook desconhecido, na mesma rede, abre sua própria conexão e escreve 0x0000 na bobina 0. O CLP obedece e a bomba para. O Modbus não pergunta quem está falando: quem alcança a porta 502 comanda o processo. Ligue a opção Segurança para ver a mesma lição com Modbus/TCP Security.',
            'An unknown laptop on the same network opens its own connection and writes 0x0000 to coil 0. The PLC obeys and the pump stops. Modbus does not ask who is talking: whoever can reach port 502 runs the process. Turn the Security option on to see the same lesson with Modbus/TCP Security.',
          ),
          facts: [
            [tx('Origem', 'Source'), same(INTRUDER.ip)],
            [tx('Comando', 'Command'), tx('Função 5, bobina 0, desligar', 'Function 5, coil 0, off')],
            [tx('Autenticação', 'Authentication'), tx('Nenhuma', 'None')],
          ],
        },
  )
  return steps
}
