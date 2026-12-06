/** Plain startup record passed from the facade to its native Worker. */
export interface NativeNodeOptions {
  stateDir: string;
  ipcDir: string;
  configFile?: string;
  /** Optional immutable app-private generation containing a hellos directory. */
  bootstrapDataDir?: string;
  peerMode: string;
  tcpBind?: string;
  udp4Bind?: string;
  udp6Bind?: string;
  dnsServers?: string;
  startupTimeoutMs: number;
  drainTimeoutMs: number;
}

export interface NodeListener {
  /** A value from NodeListenerTransport. */
  readonly transport: number;
  /** A value from NodeListenerFamily. */
  readonly family: number;
  readonly port: number;
  /** IP octets in network order: four for IPv4 or sixteen for IPv6. */
  readonly address: Uint8Array;
  /** IPv6 scope and flow information; both zero for IPv4. */
  readonly scopeId: number;
  readonly flowInfo: number;
}

export interface NodeSnapshot {
  phase: number;
  hasReady: boolean;
  /** The verified peer identity at initial readiness. */
  peer: Uint8Array;
  /** All IP endpoints at initial readiness, retained across shutdown. */
  readonly listeners: ReadonlyArray<NodeListener>;
  unixMtu: number;
  error?: string;
}

export interface NativeNode {
  snapshot(): NodeSnapshot;
  requestStop(): void;
  notifyNetworkChange(): void;
  /** Whitespace-separated numeric endpoints; an empty string clears the upstreams. */
  setDnsServers(servers: string): void;
  vpnNext(): VpnCommand | undefined;
  /** False if the native installation retired without enabling forwarding. */
  vpnInstalled(token: VpnRouteToken, fd: number): boolean;
  vpnComplete(token: VpnRouteToken, outcome: number): void;
  vpnRevoke(routesAbsent: boolean): void;
  close(): void;
}

export interface VpnRouteToken {
  /** Exact unsigned 64-bit values, encoded as decimal across Workers. */
  epoch: string;
  revision: string;
}

export interface VpnPrefix {
  bits: number;
  network: string;
  interfaceAddress: string;
}

export interface VpnCommand extends VpnRouteToken {
  kind: number;
  mtu: number;
  ipv4?: VpnPrefix;
  ipv6?: VpnPrefix;
}

interface NativeModule {
  start(options: NativeNodeOptions): NativeNode;
  /** Worker entry, after the ability has reserved and protected the process. */
  startVpn(options: NativeNodeOptions, maximumPacket: number): NativeNode;
  /** Check the original Worker claim synchronously before creating the VPN. */
  checkVpnSubmission(token: VpnRouteToken): boolean;
  reserveVpnProcess(): void;
  releaseVpnProcess(): void;
  /** Resolve the callback's interface name; zero means unavailable or invalid. */
  interfaceIndex(interfaceName: string): number;
}

declare const nativeModule: NativeModule;
export default nativeModule;
