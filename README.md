# Industrial Protocol Explorer

Lições interativas sobre protocolos industriais, gateways e convergência OT/TI, quadro a quadro e com todos os bytes decodificados.

Inspirado no [Protocol Explorer](https://protocol-explorer-alpha.vercel.app/), de Dilum Sanjaya, que faz o mesmo para os protocolos da internet. Este projeto é uma implementação original: não usa código, textos nem arte daquele site.

## O que já existe

- **Lição de Modbus TCP** numa estação de bombeamento: conexão, leitura de registradores, escrita de setpoint, partida da bomba, exceção e um intruso na rede.
- **Três vistas sincronizadas** do mesmo quadro:
  - **Topologia** em terraços isométricos, um por nível Purdue, com o quadro animado e o efeito no processo (a bomba liga).
  - **Sequência** entre os equipamentos.
  - **Bytes**: camada por camada, campo a campo, ao lado do dump hexadecimal. Passar o mouse num campo destaca seus bytes.
- **Opção Segurança**: desligada por padrão. Ligada, mostra as escolhas de criptografia e regera a lição com Modbus/TCP Security:
  - TLS 1.2 ou 1.3, sete suítes de cifra, autenticação mútua opcional.
  - Vista "no fio" (o que um sniffer captura) ou "decifrado" (o que os dois lados enxergam).
  - Resumo da suíte escolhida: troca de chaves, autenticação, cifra, integridade, sigilo futuro e confidencialidade.
- **Português e inglês**, tema claro e escuro, atalhos de teclado (espaço, ← →, R).

O roteiro completo (protocolos, cenários de gateway e fases) está em [docs/PLANO.md](docs/PLANO.md).

## Rodar

```sh
npm install
npm run dev      # servidor de desenvolvimento
npm test         # testes de bytes
npm run build    # verificação de tipos e build estático em dist/
```

## Como o código se organiza

| Pasta | Conteúdo |
|---|---|
| `src/core` | Tipos de lição e o `LayerBuilder`, que escreve os bytes e a explicação de cada campo na mesma chamada |
| `src/protocols` | Codificadores: Ethernet, IPv4, TCP, Modbus, TLS |
| `src/lessons` | Lições como dados. O catálogo fica em `index.ts` |
| `src/ui` | Motor: topologia, sequência, bytes, player e painel de segurança |
| `tests` | Vetores da especificação Modbus e verificações estruturais de todo quadro de toda variante |

Para acrescentar um protocolo: escreva o codificador em `src/protocols`, monte a lição em `src/lessons` como uma função de `SecurityOptions` e registre-a no catálogo. O motor não precisa mudar.

## O que é real e o que é exemplo

Estrutura dos quadros, comprimentos, checksums, números de sequência e identificadores são calculados de verdade e verificados nos testes. Endereços, valores aleatórios, chaves, assinaturas, certificados e bytes cifrados são valores de exemplo fixos; a vista de bytes marca cada um deles. Nenhuma troca de chaves ou cifra é executada.

## Licença

MIT.
