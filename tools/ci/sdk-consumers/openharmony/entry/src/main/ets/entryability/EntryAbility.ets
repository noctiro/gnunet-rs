import { UIAbility, Want } from '@kit.AbilityKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import { window } from '@kit.ArkUI';
import { GnNode, ListeningPeers, NodeListenerFamily, NodeListenerTransport, NodePhase, OutboundTcpPeers } from 'gnunet_node';
import type { NodeSnapshot } from 'gnunet_node';

const TAG = 'GnunetConsumer';

enum PeerProfile {
  Listening = 'listening',
  OutboundTcp = 'outbound-tcp'
}

interface ProbePorts {
  tcpIpv4: number;
  udpIpv4: number;
  udpIpv6: number;
}

function listenerPort(snapshot: NodeSnapshot, transport: NodeListenerTransport,
  family: NodeListenerFamily, address: Uint8Array): number {
  const matches = snapshot.listeners.filter((listener): boolean =>
    listener.transport === transport && listener.family === family);
  if (matches.length !== 1) throw new Error(`Expected one GNUnet listener for transport ${transport}, IPv${family}`);
  const listener = matches[0];
  if (listener.port <= 0 || listener.port > 65535 || listener.scopeId !== 0 || listener.flowInfo !== 0 ||
    listener.address.length !== address.length) {
    throw new Error('GNUnet readiness returned an invalid loopback listener');
  }
  for (let i = 0; i < address.length; ++i) {
    if (listener.address[i] !== address[i]) throw new Error('GNUnet readiness returned the wrong loopback address');
  }
  return listener.port;
}

function listenerPorts(snapshot: NodeSnapshot, profile: PeerProfile): ProbePorts {
  if (snapshot.unixMtu !== 0) throw new Error('GNUnet readiness enabled an unexpected UNIX communicator');
  if (profile === PeerProfile.OutboundTcp) {
    if (snapshot.listeners.length !== 0) throw new Error('GNUnet outbound TCP readiness exposed a peer listener');
    return { tcpIpv4: 0, udpIpv4: 0, udpIpv6: 0 };
  }
  if (snapshot.listeners.length !== 3) throw new Error('GNUnet readiness returned an unexpected listener count');
  const loopback4 = new Uint8Array([127, 0, 0, 1]);
  const loopback6 = new Uint8Array(16);
  loopback6[15] = 1;
  return {
    tcpIpv4: listenerPort(snapshot, NodeListenerTransport.Tcp, NodeListenerFamily.Ipv4, loopback4),
    udpIpv4: listenerPort(snapshot, NodeListenerTransport.Udp, NodeListenerFamily.Ipv4, loopback4),
    udpIpv6: listenerPort(snapshot, NodeListenerTransport.Udp, NodeListenerFamily.Ipv6, loopback6)
  };
}

async function ready(owner: GnNode): Promise<NodeSnapshot> {
  for (let attempt = 0; attempt < 400; ++attempt) {
    const snapshot = await owner.snapshot();
    if (snapshot.phase === NodePhase.Ready) {
      if (!snapshot.hasReady || snapshot.peer.length !== 32) {
        throw new Error('GNUnet readiness omitted the peer identity');
      }
      return snapshot;
    }
    if (snapshot.phase !== NodePhase.Starting) {
      throw new Error(snapshot.error ?? `GNUnet left startup in phase ${snapshot.phase}`);
    }
    await new Promise<void>((resolve): void => { setTimeout((): void => resolve(), 50); });
  }
  throw new Error('GNUnet did not become ready');
}

export default class EntryAbility extends UIAbility {
  private node?: Promise<GnNode>;
  private destroying: boolean = false;

  onCreate(want: Want): void {
    const probe = want.parameters?.['gnunetProbe'];
    if (typeof probe !== 'string') return;
    const fields = probe.split(':');
    if (fields.length !== 2 || !/^[0-9a-f]{32}$/.test(fields[0])) return;
    const token = fields[0];
    const profile = fields[1] === PeerProfile.Listening ? PeerProfile.Listening :
      fields[1] === PeerProfile.OutboundTcp ? PeerProfile.OutboundTcp : undefined;
    if (profile === undefined) return;
    this.exercise(token, profile).catch((error: Error): void => {
      hilog.error(0, TAG, 'GNUNET_LIFECYCLE %{public}s FAIL %{public}s', token, error.message);
    });
  }

  private async exercise(token: string, profile: PeerProfile): Promise<void> {
    // Application roots are provisioned for a release. UIAbility's module
    // roots can be created with group permissions when first requested.
    const app = this.context.getApplicationContext();
    const launch = GnNode.launch({
      stateDir: app.filesDir,
      ipcDir: app.cacheDir,
      peers: profile === PeerProfile.Listening ? new ListeningPeers('127.0.0.1:0', '127.0.0.1:0', '[::1]:0') :
        new OutboundTcpPeers(),
      startupTimeoutMs: 15000,
      drainTimeoutMs: 5000
    });
    this.node = launch;
    try {
      const owner = await launch;
      let ports: ProbePorts;
      let peer = '';
      try {
        const snapshot = await ready(owner);
        ports = listenerPorts(snapshot, profile);
        for (let i = 0; i < snapshot.peer.length; ++i) {
          peer += snapshot.peer[i].toString(16).padStart(2, '0');
        }
        if (peer === '0'.repeat(64)) throw new Error('GNUnet returned a zero peer identity');
        await owner.setDnsServers(['127.0.0.1:1053']);
        await owner.setDnsServers([]);
        await owner.requestStop();
      } finally {
        await owner.close();
      }
      if (this.destroying) throw new Error('Ability was destroyed during the lifecycle probe');
      hilog.info(0, TAG, 'GNUNET_LIFECYCLE %{public}s OK %{public}s %{public}s %{public}d %{public}d %{public}d',
        token, profile, peer, ports.tcpIpv4, ports.udpIpv4, ports.udpIpv6);
    } finally {
      this.node = undefined;
    }
  }

  onWindowStageCreate(stage: window.WindowStage): void {
    stage.loadContent('pages/Index').catch((error: Error): void => {
      hilog.error(0, TAG, 'Could not load the page: %{public}s', error.message);
    });
  }

  onDestroy(): void {
    this.destroying = true;
    this.node?.then((owner: GnNode): Promise<void> => owner.close()).catch((error: Error): void => {
      hilog.error(0, TAG, 'Could not close the node: %{public}s', error.message);
    });
  }
}
