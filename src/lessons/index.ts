import { tx, type LessonEntry } from '../core/types'
import { buildModbusTcp } from './modbus-tcp'

/** The catalogue. Entries without `build` are on the roadmap (docs/PLANO.md). */
export const LESSONS: LessonEntry[] = [
  { id: 'modbus-tcp', name: 'Modbus TCP', tagline: tx('Controle industrial sobre TCP', 'Industrial control over TCP'), phase: 1, build: buildModbusTcp, securable: true },
  { id: 'modbus-rtu', name: 'Modbus RTU', tagline: tx('Mestre e escravos em RS-485', 'Master and slaves on RS-485'), phase: 1 },
  { id: 'opc-ua', name: 'OPC UA', tagline: tx('Modelo de informação e sessões', 'Information model and sessions'), phase: 1 },
  { id: 'mqtt', name: 'MQTT', tagline: tx('Publicação e assinatura', 'Publish and subscribe'), phase: 1 },
  { id: 'sparkplug-b', name: 'Sparkplug B', tagline: tx('MQTT com estado para IIoT', 'Stateful MQTT for IIoT'), phase: 1 },
  { id: 'gw-rtu-tcp', name: 'Gateway RTU ↔ TCP', tagline: tx('Tradução serial para Ethernet', 'Serial to Ethernet translation'), phase: 1 },
  { id: 'gw-modbus-opcua', name: 'Gateway Modbus → OPC UA', tagline: tx('Registradores viram nós tipados', 'Registers become typed nodes'), phase: 1 },
  { id: 'profinet', name: 'PROFINET', tagline: tx('Tempo real cíclico', 'Cyclic real time'), phase: 2 },
  { id: 'ethernet-ip', name: 'EtherNet/IP', tagline: tx('CIP explícito e implícito', 'Explicit and implicit CIP'), phase: 2 },
  { id: 's7comm', name: 'S7comm', tagline: tx('Blocos de dados na porta 102', 'Data blocks on port 102'), phase: 2 },
  { id: 'ethercat', name: 'EtherCAT', tagline: tx('Processamento em passagem', 'Processing on the fly'), phase: 2 },
]

export const PHASES = [
  tx('Fase 1 · Espinha OT/TI', 'Phase 1 · OT/IT backbone'),
  tx('Fase 2 · Ethernet industrial', 'Phase 2 · Industrial Ethernet'),
]
