# Industrial Protocol Explorer — análise e plano

Análise do [Protocol Explorer](https://protocol-explorer-alpha.vercel.app/) (verificado em 2026-12-07) e plano para um explorador equivalente voltado a protocolos industriais, gateways e convergência OT/TI.

## 1. Análise do projeto de referência

### O que é

Aplicação educacional de página única, de Dilum Sanjaya, que mostra protocolos de rede "pacote a pacote". Cada protocolo é uma lição guiada em passos, com todos os bytes decodificados.

| Aspecto | O que o site faz |
|---|---|
| Catálogo | 39 protocolos: 11 de núcleo, 19 de aplicação, 9 de segurança |
| Cobertura OT | Apenas **Modbus/TCP** (6 passos: conexão na porta 502, FC 3, FC 6, FC 5, exceção, ausência de segurança) |
| Vista de rede | Diagrama isométrico com nós fixos (cliente, switch, servidor) e pacotes animados |
| Vista de sequência | Diagrama de sequência entre dois ou mais nós, com saltos de tempo |
| Fluxo de pacotes | Lista no estilo Wireshark (nº, tempo, origem, destino, protocolo, info, tamanho), com play, passo e velocidade |
| Decodificação | Barra de camadas (Ethernet › IPv4 › TCP › Modbus), campo a campo com explicação, mais dump hexadecimal |
| Extras | Indicador de camada OSI, busca (Ctrl K), tema claro/escuro, 22 idiomas, atalhos de teclado |
| Técnica | Site estático (Vite), sem backend, CSP restrita, idiomas carregados sob demanda, bundle principal de ~500 kB |

### Pontos fortes a preservar

- **Três vistas sincronizadas** do mesmo evento: topologia, sequência e bytes.
- **Narrativa por passos** com um cenário concreto (estação de bombeamento no Modbus).
- **Bytes reais**: o que aparece no dump é um quadro válido, não uma ilustração.
- **Sem instalação**: tudo roda no navegador.

### Lacunas para o domínio industrial

O modelo do site assume "dois endpoints IP trocando pacotes". Isso não representa bem a automação industrial:

1. **Meios não-IP**: RS-485, CAN, 4–20 mA/HART e IO-Link não têm IP nem porta.
2. **Tempo real cíclico**: PROFINET RT, EtherCAT e I/O implícito do EtherNet/IP são trocas periódicas, não pedido/resposta.
3. **Publicação/assinatura**: MQTT e OPC UA PubSub passam por um broker e têm vários assinantes.
4. **Tradução em gateway**: o quadro que entra é diferente do que sai. O site não tem como mostrar o mapeamento entre os dois.
5. **Modelo de informação**: registrador 40001, tag do CLP, NodeId OPC UA e tópico MQTT são o mesmo dado com nomes diferentes.
6. **Arquitetura em níveis**: não há noção de níveis Purdue, zonas, conduítes ou DMZ industrial.

### Restrição de licença

O site não publica código-fonte nem licença. Este projeto é uma **implementação original** sob licença MIT: reaproveita a ideia das três vistas sincronizadas e dá crédito ao site, mas não usa seu código, seus textos nem sua arte.

## 2. Modelo conceitual proposto

Cinco extensões ao modelo "pacote entre dois IPs":

### 2.1 Topologia em níveis

A vista de rede é organizada pelos níveis do modelo Purdue, com zonas e conduítes da IEC 62443. Cada nível é um terraço isométrico; os quadros descem e sobem pelos enlaces que cruzam de um terraço para o outro.

| Nível | Nós representados |
|---|---|
| 0 — Processo | Sensor, atuador, inversor, medidor |
| 1 — Controle | CLP, RTU, remota de I/O, mestre IO-Link |
| 2 — Supervisão | IHM, SCADA, estação de engenharia |
| 3 — Operações | Historiador, MES, servidor OPC UA agregador |
| DMZ industrial | Firewall, proxy, diodo de dados, broker replicado |
| 4/5 — Corporativo e nuvem | ERP, data lake, plataforma IIoT, dashboards |

Gateways e dispositivos de borda aparecem **na fronteira entre níveis**, que é onde a tradução acontece.

### 2.2 Enlaces tipados

Cada ligação tem um meio (RS-485, CAN, Ethernet, Ethernet com TSN, laço 4–20 mA, sem fio) e propriedades próprias: taxa, topologia (barramento, anel, estrela), terminação. O quadro decodificado começa na camada certa para aquele meio; num RS-485 não existe cabeçalho Ethernet.

### 2.3 Padrões de comunicação

| Padrão | Exemplos | Representação |
|---|---|---|
| Mestre/escravo com varredura | Modbus RTU, PROFIBUS DP | Sequência com ciclo de polling e timeouts |
| Cliente/servidor | Modbus TCP, OPC UA, S7comm | Sequência de pedido/resposta (igual ao site) |
| Cíclico produtor/consumidor | PROFINET RT, EtherNet/IP I/O, EtherCAT | Linha do tempo com ciclo, jitter e watchdog |
| Publicação/assinatura | MQTT, Sparkplug B, OPC UA PubSub | Broker no centro, leque para assinantes |
| Reporte por exceção | DNP3, IEC 60870-5-104, GOOSE | Evento espontâneo, com retransmissão |

### 2.4 Tradução como elemento de primeira classe

É a parte central do pedido. Um evento de **tradução** liga um quadro de entrada a um quadro de saída dentro de um gateway:

- **Vista lado a lado**: decodificação do quadro de entrada à esquerda e do de saída à direita, com linhas ligando os campos correspondentes (por exemplo, os 2 bytes do registrador ↔ o `Float` do DataValue OPC UA).
- **Tabela de mapeamento** do gateway visível: endereço de origem, tipo, escala, ordem de bytes, nome de destino.
- **O que se perde e o que se ganha**: Modbus não tem timestamp nem qualidade; o gateway os cria. Uma exceção Modbus vira `StatusCode Bad` em OPC UA.
- **Desacoplamento temporal**: o gateway faz polling a 1 s no lado OT e publica por mudança no lado TI. As duas cadências aparecem na mesma linha do tempo.

### 2.5 "Siga o valor"

Modo que destaca um único dado físico em toda a cadeia e mostra como ele é nomeado e codificado em cada salto:

```
72,4 °C → 15,58 mA → contagem 19 532 → HR 40001 = 0x02D4 (×0,1)
        → ns=2;s=Bomba1.Temperatura (Float 72.4, Good, timestamp)
        → spBv1.0/Planta/DDATA/Edge1/Bomba1  (métrica protobuf)
        → linha no historiador / painel
```

## 3. Catálogo de protocolos por fase

### Fase 1 — Espinha OT/TI

| Protocolo | Passos principais da lição |
|---|---|
| Modbus RTU | Quadro serial, endereço de escravo, CRC-16, silêncio de 3,5 caracteres, polling de vários escravos |
| Modbus TCP | Cabeçalho MBAP, Unit ID, funções 1–6/15/16, exceções |
| OPC UA (cliente/servidor) | Hello/Ack, OpenSecureChannel, CreateSession, Browse, Read, Subscription com MonitoredItems |
| MQTT 3.1.1/5 | CONNECT, SUBSCRIBE, PUBLISH com QoS 0/1/2, retained, Last Will |
| Sparkplug B | NBIRTH/DBIRTH, DDATA, NDEATH, estado do host primário, payload protobuf |

### Fase 2 — Ethernet industrial

| Protocolo | Passos principais da lição |
|---|---|
| PROFINET | DCP (descoberta e nome), conexão por RPC, dados cíclicos RT (EtherType 0x8892), alarmes |
| EtherNet/IP + CIP | ListIdentity, RegisterSession, mensagens explícitas, ForwardOpen, I/O implícito por UDP 2222 |
| S7comm | TPKT/COTP na porta 102, Setup Communication, leitura e escrita de DB |
| EtherCAT | Processamento em passagem, working counter, relógios distribuídos |

### Fase 3 — Barramentos de campo e dispositivos

PROFIBUS DP, CANopen (NMT, PDO, SDO), DeviceNet, HART sobre 4–20 mA, IO-Link e AS-Interface.

### Fase 4 — Utilidades, energia e predial

DNP3, IEC 60870-5-104, IEC 61850 (MMS, GOOSE, Sampled Values), BACnet/IP e MS/TP, KNX e M-Bus.

### Fase 5 — Convergência e segurança

- **Integração TI**: OPC UA PubSub (UADP e JSON sobre MQTT), OPC UA sobre TSN, AMQP, Kafka, REST, escrita em historiador e SQL, Unified Namespace.
- **Segurança**: OPC UA SecureChannel e certificados, Modbus/TCP Security (TLS, porta 802), CIP Security, DNP3 Secure Authentication, zonas e conduítes IEC 62443, DMZ industrial, diodo de dados.

## 4. Cenários de gateway e convergência

Cada cenário é uma lição própria que combina dois ou mais protocolos do catálogo.

| # | Cenário | Tradução mostrada | Fase |
|---|---|---|---|
| G1 | Gateway serial | Modbus RTU ↔ Modbus TCP: troca de CRC por MBAP, Unit ID vira endereço de escravo | 1 |
| G2 | Borda OPC UA | Modbus TCP → OPC UA: registradores viram nós tipados com qualidade e timestamp | 1 |
| G3 | Borda IIoT | OPC UA → MQTT/Sparkplug B: assinatura vira publicação por exceção | 1 |
| G4 | Sensor ao painel | "Siga o valor" completo, do 4–20 mA ao dashboard, atravessando G1–G3 | 1 |
| G5 | Proxy de barramento | PROFIBUS DP ↔ PROFINET: escravo DP aparece como módulo de um dispositivo PN | 3 |
| G6 | Mestre IO-Link | IO-Link → PROFINET (dados de processo) e → OPC UA/MQTT (diagnóstico) em paralelo | 3 |
| G7 | CLP como gateway | S7comm ou CIP → OPC UA pelo servidor embarcado do CLP | 2 |
| G8 | Travessia da DMZ | Replicação de broker ou agregador OPC UA; só conexões de saída a partir do OT | 5 |
| G9 | Diodo de dados | Fluxo unidirecional com réplica do lado TI | 5 |
| G10 | Subestação | IEC 61850 → IEC 104/DNP3 no gateway de telecontrole | 4 |
| G11 | Unified Namespace | Vários gateways publicam num broker; MES, historiador e nuvem assinam | 5 |

## 5. Arquitetura técnica

- **Stack**: Vite + TypeScript, sem framework pesado, vistas em SVG, site estático.
- **Lições como dados**: cada lição é um arquivo declarativo (nós, enlaces, passos, eventos) validado por esquema. Acrescentar um protocolo não deve exigir mexer no motor.
- **Codificadores reais**: cada protocolo tem um codificador que gera os bytes (CRC-16 do Modbus, MBAP, binário OPC UA, pacotes MQTT, protobuf Sparkplug). A decodificação campo a campo sai da mesma definição, o que evita dump e explicação divergentes.
- **Testes de bytes**: cada codificador é verificado contra vetores conhecidos das especificações e contra capturas de referência.
- **Tipos de evento**: `frame` (um quadro num enlace), `cyclic` (troca periódica), `publish` (com leque) e `translate` (entrada → saída com mapeamento).
- **Idiomas**: pt-BR e inglês desde o início, textos fora do código.

Esboço de um evento de tradução:

```ts
{
  type: 'translate',
  at: 'edge-gateway',
  in:  { link: 'plant-lan', frame: modbusTcp.response({ unit: 1, fc: 3, values: [0x02d4] }) },
  out: { link: 'ot-backbone', frame: opcua.dataChange({ nodeId: 'ns=2;s=Bomba1.Temperatura', value: 72.4 }) },
  map: [{ from: 'in.modbus.registers[0]', to: 'out.opcua.value', via: 'int16 × 0,1 → Float' }],
  added: ['sourceTimestamp', 'statusCode'],
}
```

## 6. Roteiro

| Marco | Entrega | Critério de aceite |
|---|---|---|
| M0 — Motor | Esquema de lição, vistas de rede/sequência/bytes, player de passos | Lição de Modbus TCP reproduzida a partir de dados, bytes testados |
| M1 — Serial e níveis | Enlaces tipados, topologia Purdue, Modbus RTU, cenário G1 | Quadro RTU com CRC correto; G1 mostra os dois quadros lado a lado |
| M2 — Espinha OT/TI | OPC UA, MQTT, Sparkplug B, eventos `publish` e `translate`, G2–G4 | "Siga o valor" funciona do sensor ao painel |
| M3 — Tempo real | Evento `cyclic` com linha do tempo, PROFINET, EtherNet/IP, S7comm, EtherCAT, G7 | Ciclo, jitter e watchdog visíveis |
| M4 — Campo | Fase 3 e cenários G5–G6 | — |
| M5 — Setores | Fase 4 e cenário G10 | — |
| M6 — Convergência segura | Fase 5 e cenários G8, G9, G11 | Zonas e conduítes visíveis na topologia |

M0–M2 formam o produto mínimo: já respondem "como um dado de chão de fábrica chega à TI".

## 7. Decisões tomadas

| Decisão | Escolha |
|---|---|
| Origem do código | Implementação original, com crédito ao Protocol Explorer no rodapé e no README |
| Estilo visual | Topologia em 2,5D: um terraço isométrico por nível Purdue, com identidade visual própria |
| Segurança | Toda lição começa sem segurança. Uma opção global liga a variante segura e só então mostra as escolhas de criptografia |
| Ordem das fases | Mantida: 1 → 2 → 3 → 4 → 5 |

### Como a opção de segurança funciona

- **Desligada (padrão):** a lição mostra o protocolo como ele é no fio, sem cifra.
- **Ligada:** aparece um painel com versão do TLS, suíte de cifra, autenticação mútua e a vista (no fio ou decifrado). A lição é regerada com a escolha: porta, handshake, tamanho dos registros e o que um intruso consegue fazer mudam de acordo.
- **Por lição:** cada lição declara se tem variante segura e qual mecanismo usa. Modbus TCP usa o Modbus/TCP Security (TLS na porta 802, papel no certificado do cliente). OPC UA usará SecureChannel; MQTT, TLS com autenticação do broker.
- **Honestidade dos bytes:** estrutura, comprimentos e identificadores são reais. Aleatórios, chaves, assinaturas, certificados e bytes cifrados são valores de exemplo, marcados como tal na vista de bytes.

## 8. Estado

| Marco | Estado |
|---|---|
| M0 — Motor | Entregue: três vistas, player de passos, lição de Modbus TCP, opção de segurança com TLS 1.2/1.3 e sete suítes, testes de bytes |
| M1 em diante | A fazer |
