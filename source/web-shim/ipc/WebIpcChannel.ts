import { IpcChannel } from '../../common/ipc/lib/IpcChannel';
import { invoke, subscribe } from './webIpcRouter';

/**
 * Drop-in replacement for RendererIpcChannel. Routes request/response
 * traffic through the web IPC router (bridge endpoints + browser shims)
 * instead of Electron's ipcRenderer.
 */
export class WebIpcChannel<Incoming, Outgoing> extends IpcChannel<
  Incoming,
  Outgoing
> {
  private get channelName(): string {
    return this._broadcastChannel.replace(/-broadcast$/i, '');
  }

  async send(message: Outgoing): Promise<Incoming> {
    return (await invoke(this.channelName, message)) as Incoming;
  }

  async request(message: Outgoing): Promise<Incoming> {
    return (await invoke(this.channelName, message)) as Incoming;
  }

  onReceive(handler: (message: Incoming) => Promise<Outgoing>): void {
    subscribe(this.channelName, ((payload: unknown) =>
      handler(payload as Incoming)) as (payload: unknown) => Promise<unknown>);
  }

  onRequest(handler: (arg0: Incoming) => Promise<Outgoing>): void {
    subscribe(this.channelName, ((payload: unknown) =>
      handler(payload as Incoming)) as (payload: unknown) => Promise<unknown>);
  }
}

export { WebIpcChannel as RendererIpcChannel };
