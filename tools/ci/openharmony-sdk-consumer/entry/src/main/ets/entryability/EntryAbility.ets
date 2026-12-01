import { UIAbility, Want } from '@kit.AbilityKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import { window } from '@kit.ArkUI';
import { GnNode, NodePhase } from 'gnunet_node';
import type { NodeSnapshot } from 'gnunet_node';

const TAG = 'GnunetConsumer';

async function ready(owner: GnNode): Promise<NodeSnapshot> {
  for (let attempt = 0; attempt < 400; ++attempt) {
    const snapshot = await owner.snapshot();
    if (snapshot.phase === NodePhase.Ready) {
      if (!snapshot.hasReady || snapshot.peer.length !== 32 || snapshot.tcpPort === 0 || snapshot.udp4Port === 0) {
        throw new Error('GNUnet readiness omitted identity or listeners');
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
    const token = want.parameters?.['gnunetProbe'];
    if (typeof token !== 'string' || !/^[0-9a-f]{32}$/.test(token)) return;
    this.exercise(token).catch((error: Error): void => {
      hilog.error(0, TAG, 'GNUNET_LIFECYCLE %{public}s FAIL %{public}s', token, error.message);
    });
  }

  private async exercise(token: string): Promise<void> {
    // Application roots are provisioned for a release. UIAbility's module
    // roots can be created with group permissions when first requested.
    const app = this.context.getApplicationContext();
    const launch = GnNode.launch({
      stateDir: app.filesDir,
      ipcDir: app.cacheDir,
      tcpBind: '127.0.0.1:0',
      udp4Bind: '127.0.0.1:0',
      startupTimeoutMs: 15000,
      drainTimeoutMs: 5000
    });
    this.node = launch;
    try {
      const owner = await launch;
      let snapshot: NodeSnapshot;
      let peer = '';
      try {
        snapshot = await ready(owner);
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
      hilog.info(0, TAG, 'GNUNET_LIFECYCLE %{public}s OK %{public}s %{public}d %{public}d',
        token, peer, snapshot.tcpPort, snapshot.udp4Port);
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
