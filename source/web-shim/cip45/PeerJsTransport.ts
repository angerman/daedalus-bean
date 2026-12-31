import type { PeerOptions } from 'peerjs';
import type { Cip45Channel, Cip45Transport } from './Cip45PeerConnect';
import { CIP30_READ_METHODS, CIP95_READ_METHODS, invalidRequest } from '../cip30/Cip30Contract';

const methods = [...CIP30_READ_METHODS, ...CIP95_READ_METHODS, 'signData', 'cip95.signData', 'signTx', 'submitTx'];

function paramsFor(method: string, args: unknown[]): Record<string, unknown> {
  const [a, b] = args;
  switch (method) {
    case 'getUtxos': return { amount: a, paginate: b };
    case 'getCollateral': return { amount: (a as { amount?: string })?.amount };
    case 'getUsedAddresses': return { paginate: a };
    case 'signTx': return { txHex: a, partialSign: b };
    case 'submitTx': return { txHex: a };
    case 'signData':
    case 'cip95.signData': return { addr: a, payloadHex: b };
    default: return {};
  }
}

// PeerConnect's PeerJS wire protocol uses connect -> api -> invoke. The
// channel is ready only once the dApp has acknowledged API injection.
export function createWebRtcTransport(options?: PeerOptions): Cip45Transport {
  return {
    async connect(pairing) {
      const identifier = pairing.peerId || pairing.identifier;
      if (!/^[a-z0-9][a-z0-9_-]{0,127}$/i.test(identifier)) {
        throw invalidRequest('Invalid PeerConnect identifier');
      }
      // A peer is not a website. Bind the grant to this connection, never to
      // the URL advertised by the dApp or another peer's persisted grant.
      pairing.websiteOrigin = 'https://' + crypto.randomUUID() + '.cip45.invalid';
      const { Peer } = await import('peerjs');
      const peer = new Peer(options ?? {});
      return new Promise<Cip45Channel>((resolve, reject) => {
        let closed = false;
        let onClose: (() => void) | undefined;
        let receive: ((data: string) => void) | undefined;
        const queued: string[] = [];
        const close = (reason: string) => {
          if (closed) return;
          closed = true;
          clearTimeout(timer);
          peer.destroy();
          reject(new Error(reason));
          onClose?.();
        };
        const timer = setTimeout(() => close('PeerConnect registration timed out'), 30000);
        peer.on('error', () => close('PeerConnect signaling failed'));
        peer.once('open', () => {
          const conn = peer.connect(identifier, { reliable: true });
          const wallet = { name: 'DaedalusBeanP2P', version: '1', icon: '', requestAutoconnect: false };
          let step: 'connect' | 'api' | 'ready' = 'connect';
          const send = (frame: unknown) => conn.send(JSON.stringify(frame));
          const call = (method: string, args: unknown) =>
            send({ _rpcId: method, _method: method, _args: args });
          conn.on('open', () => call('connect', wallet));
          conn.on('close', () => close('Peer disconnected'));
          conn.on('error', () => close('Peer channel failed'));
          conn.on('data', (data) => {
            let msg;
            try { msg = typeof data === 'string' ? JSON.parse(data) : data; }
            catch { return close('Invalid PeerConnect message'); }
            if (!msg || typeof msg._rpcId !== 'string') return close('Missing RPC id');
            if (msg._method === 'shutdown') return close('Peer disconnected');
            if (step !== 'ready') {
              if (msg._rpcId !== step || msg._result?.connected !== true || msg._error) {
                return close('Peer declined wallet registration');
              }
              if (step === 'connect') {
                const info = msg._result.dApp;
                pairing.label = String(info?.name || 'Peer') + ' (' + identifier + ')';
                step = 'api';
                call('api', { api: { ...wallet, apiVersion: '1', methods,
                  experimentalApi: '{}', fullExperimentalApi: '{}' } });
                return;
              }
              clearTimeout(timer);
              step = 'ready';
              resolve({
                send(raw) {
                  const reply = JSON.parse(raw);
                  send({ _rpcId: reply.id, _result: reply.result, _error: reply.error });
                },
                onMessage(listener) {
                  receive = listener;
                  queued.splice(0).forEach(listener);
                },
                onClose(listener) { onClose = listener; if (closed) listener(); },
                close: () => close('Wallet disconnected'),
              });
              return;
            }
            if (msg._method !== 'invoke' || !Array.isArray(msg._args) || !methods.includes(msg._args[0])) {
              send({ _rpcId: msg._rpcId, _error: invalidRequest('Unknown wallet method').toPayload() });
              return;
            }
            const [method, ...args] = msg._args;
            const raw = JSON.stringify({ method, id: msg._rpcId, params: paramsFor(method, args) });
            if (receive) receive(raw);
            else queued.push(raw);
          });
        });
      });
    },
  };
}
