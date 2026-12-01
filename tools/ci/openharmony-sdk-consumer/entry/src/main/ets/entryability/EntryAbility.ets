import { UIAbility } from '@kit.AbilityKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import { window } from '@kit.ArkUI';
import { GnNode } from 'gnunet_node';

const TAG = 'GnunetConsumer';

export default class EntryAbility extends UIAbility {
  private node?: Promise<GnNode>;

  onCreate(): void {
    const node = GnNode.launch({
      stateDir: this.context.filesDir,
      ipcDir: this.context.cacheDir,
      tcpBind: '127.0.0.1:0',
      udp4Bind: '127.0.0.1:0',
      startupTimeoutMs: 15000,
      drainTimeoutMs: 5000
    });
    this.node = node;
    node.then(async (owner: GnNode): Promise<void> => {
      const snapshot = await owner.snapshot();
      hilog.info(0, TAG, 'GNUnet phase: %{public}d', snapshot.phase);
    }).catch((error: Error): void => {
      hilog.error(0, TAG, 'GNUnet launch or snapshot failed: %{public}s', error.message);
    });
  }

  onWindowStageCreate(stage: window.WindowStage): void {
    stage.loadContent('pages/Index').catch((error: Error): void => {
      hilog.error(0, TAG, 'Could not load the page: %{public}s', error.message);
    });
  }

  async onDestroy(): Promise<void> {
    const node = this.node;
    this.node = undefined;
    if (node !== undefined) {
      const owner = await node;
      await owner.close();
    }
  }
}
