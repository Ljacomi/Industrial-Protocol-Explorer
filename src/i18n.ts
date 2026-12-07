import type { Txt } from './core/types'

export type Lang = 'pt' | 'en'
let lang: Lang = 'pt'
export const setLang = (l: Lang): void => {
  lang = l
}
export const getLang = (): Lang => lang
export const t = (x: Txt): string => x[lang]

export const esc = (s: string): string => s.replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c] as string)
/** Translated and escaped, ready for innerHTML. */
export const h = (x: Txt): string => esc(x[lang])

const u = (pt: string, en: string): Txt => ({ pt, en })
export const UI = {
  tagline: u('Protocolos industriais, gateways e convergência OT/TI, quadro a quadro', 'Industrial protocols, gateways and OT/IT convergence, frame by frame'),
  security: u('Segurança', 'Security'),
  securityOff: u('Esta lição ainda não tem variante com segurança', 'This lesson has no secured variant yet'),
  lessons: u('Protocolos', 'Protocols'),
  soon: u('em breve', 'soon'),
  topology: u('Topologia', 'Topology'),
  sequence: u('Sequência', 'Sequence'),
  bytes: u('Bytes', 'Bytes'),
  packets: u('Fluxo de quadros', 'Frame flow'),
  play: u('Reproduzir', 'Play'),
  pause: u('Pausar', 'Pause'),
  step: u('Passo', 'Step'),
  back: u('Voltar', 'Back'),
  reset: u('Reiniciar', 'Reset'),
  speed: u('Velocidade', 'Speed'),
  no: u('Nº', 'No.'),
  time: u('Tempo', 'Time'),
  source: u('Origem', 'Source'),
  destination: u('Destino', 'Destination'),
  protocol: u('Protocolo', 'Protocol'),
  info: u('Info', 'Info'),
  size: u('Tamanho', 'Size'),
  empty: u('Pressione Reproduzir ou Passo para enviar o primeiro quadro.', 'Press Play or Step to send the first frame.'),
  overview: u('Visão geral', 'Overview'),
  about: u('Sobre o protocolo', 'About the protocol'),
  stepOf: u('Passo {a} de {b}', 'Step {a} of {b}'),
  frameOf: u('Quadro {a} de {b}', 'Frame {a} of {b}'),
  process: u('Processo', 'Process'),
  pickFrame: u('Avance a lição e clique num quadro para ver seus bytes.', 'Advance the lesson and click a frame to see its bytes.'),
  onWire: u('{n} bytes neste quadro', '{n} bytes in this frame'),
  example: u('valor de exemplo: muda a cada captura real', 'example value: differs in every real capture'),
  opaque: u('bytes que a lição não mostra de verdade: cifrados, assinaturas, certificados', "bytes the lesson cannot show for real: encrypted, signatures, certificates"),
  inner: u('Dentro do TLS, para quem tem as chaves da sessão', 'Inside TLS, for whoever holds the session keys'),
  innerHidden: u('O conteúdo deste quadro está protegido por TLS.', 'The content of this frame is protected by TLS.'),
  showClear: u('Ver decifrado', 'Show decrypted'),
  tlsVersion: u('Versão', 'Version'),
  suite: u('Suíte de cifra', 'Cipher suite'),
  mutual: u('Autenticação mútua (mTLS)', 'Mutual authentication (mTLS)'),
  view: u('Vista', 'View'),
  wire: u('No fio', 'On the wire'),
  clear: u('Decifrado', 'Decrypted'),
  keyExchange: u('Troca de chaves', 'Key exchange'),
  authentication: u('Autenticação', 'Authentication'),
  cipher: u('Cifra', 'Cipher'),
  integrity: u('Integridade', 'Integrity'),
  forwardSecrecy: u('Sigilo futuro', 'Forward secrecy'),
  confidentiality: u('Confidencialidade', 'Confidentiality'),
  yes: u('Sim', 'Yes'),
  noWord: u('Não', 'No'),
  mutualWarning: u('Fora da especificação: o Modbus/TCP Security exige certificado de cliente.', 'Outside the specification: Modbus/TCP Security requires a client certificate.'),
  exampleNote: u('Estrutura, comprimentos e identificadores são reais. Aleatórios, chaves, assinaturas, certificados e bytes cifrados são valores de exemplo.', 'Structure, lengths and identifiers are real. Randoms, keys, signatures, certificates and encrypted bytes are example values.'),
  credit: u('Inspirado no', 'Inspired by'),
  creditBy: u('de Dilum Sanjaya. Implementação original, licença MIT.', 'by Dilum Sanjaya. Original implementation, MIT licence.'),
  theme: u('Alternar tema claro/escuro', 'Toggle light/dark theme'),
  language: u('Idioma', 'Language'),
  later: u('{s} s depois', '{s} s later'),
}
export const fmt = (x: Txt, vars: Record<string, string | number>): string => t(x).replace(/\{(\w+)\}/g, (_, k) => String(vars[k]))
