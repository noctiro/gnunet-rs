import type { NativeNodeOptions } from 'libgnunet_node.so';

/** Select peer listeners here or through the configuration file. */
export class ListeningPeers {
  readonly tcpBind?: string;
  readonly udp4Bind?: string;
  readonly udp6Bind?: string;

  constructor(tcpBind?: string, udp4Bind?: string, udp6Bind?: string) {
    this.tcpBind = tcpBind;
    this.udp4Bind = udp4Bind;
    this.udp6Bind = udp6Bind;
  }
}

/** Dial GNUnet peers over TCP without opening peer listeners. */
export class OutboundTcpPeers {}

export interface NodeOptions {
  stateDir: string;
  ipcDir: string;
  configFile?: string;
  /** Optional immutable app-private generation containing a hellos directory. */
  bootstrapDataDir?: string;
  peers: ListeningPeers | OutboundTcpPeers;
  dnsServers?: string;
  startupTimeoutMs: number;
  drainTimeoutMs: number;
}

// Workers receive plain data. Only the public facade needs the peer classes.
export function nativeOptions(options: NodeOptions, dnsServers?: string): NativeNodeOptions {
  const peers = options.peers;
  const listeners = peers instanceof ListeningPeers ? peers : undefined;
  if (listeners === undefined && !(peers instanceof OutboundTcpPeers)) {
    throw new Error('Select listening or outbound TCP GNUnet peers');
  }
  return {
    stateDir: options.stateDir,
    ipcDir: options.ipcDir,
    configFile: options.configFile,
    bootstrapDataDir: options.bootstrapDataDir,
    peerMode: listeners === undefined ? 'outbound-tcp' : 'listening',
    tcpBind: listeners?.tcpBind,
    udp4Bind: listeners?.udp4Bind,
    udp6Bind: listeners?.udp6Bind,
    dnsServers: dnsServers ?? options.dnsServers,
    startupTimeoutMs: options.startupTimeoutMs,
    drainTimeoutMs: options.drainTimeoutMs
  };
}
