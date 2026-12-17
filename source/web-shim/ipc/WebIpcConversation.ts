import { IpcConversation } from '../../common/ipc/lib/IpcConversation';
import { invoke, subscribe } from './webIpcRouter';

/**
 * Drop-in replacement for RendererIpcConversation. Request/response cycles
 * are routed through the web IPC router, e.g. ELECTRON_STORE_CHANNEL is
 * handled against namespaced browser storage.
 */
export class WebIpcConversation<
  Incoming,
  Outgoing
> extends IpcConversation<Incoming, Outgoing> {
  async send(message: Outgoing): Promise<Incoming> {
    return (await invoke(this._channelName, message)) as Incoming;
  }

  async request(message: Outgoing): Promise<Incoming> {
    return (await invoke(this._channelName, message)) as Incoming;
  }

  onReceive(handler: (message: Incoming) => Promise<Outgoing>): void {
    subscribe(this._channelName, ((payload: unknown) =>
      handler(payload as Incoming)) as (payload: unknown) => Promise<unknown>);
  }

  onRequest(handler: (arg0: Incoming) => Promise<Outgoing>): void {
    subscribe(this._channelName, ((payload: unknown) =>
      handler(payload as Incoming)) as (payload: unknown) => Promise<unknown>);
  }
}

export { WebIpcConversation as RendererIpcConversation };
