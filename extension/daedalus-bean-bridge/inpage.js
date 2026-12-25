/* Daedalus Bean — CIP-30 inpage provider.
 *
 * Runs in the page (main world). Exposes window.cardano.daedalusBean per
 * CIP-30 and relays every call to the content script via window.postMessage
 * with a random per-request nonce. Holds no state beyond the pending-call
 * map and never sees keys, approvals, or the appliance origin: all of that
 * lives in the background service worker.
 */
(function () {
  'use strict';
  if (window.__daedalusBeanInjected) return;
  window.__daedalusBeanInjected = true;

  var INPAGE_TARGET = 'daedalus-bean-inpage';
  var RESPONSE_TARGET = 'daedalus-bean-inpage-response';
  var DEFAULT_TIMEOUT_MS = 180000;

  var pending = new Map();

  function makeNonce() {
    var bytes = new Uint8Array(16);
    if (window.crypto && window.crypto.getRandomValues) {
      window.crypto.getRandomValues(bytes);
    } else {
      for (var i = 0; i < bytes.length; i += 1) bytes[i] = Math.floor(Math.random() * 256);
    }
    var hex = '';
    bytes.forEach(function (b) { hex += b.toString(16).padStart(2, '0'); });
    return hex;
  }

  function cip30Error(kind, code, info) {
    var err = new Error(String(info && info.message ? info.message : info || kind));
    err.name = kind;
    err.code = code;
    err.info = info;
    return err;
  }

  function errorForMethod(method, payload) {
    var p = payload || {};
    if (typeof p.code === 'number') return cip30Error(p.kind || 'APIError', p.code, p.info || p);
    if (method === 'signTx') return cip30Error('TxSignError', 2, p);
    if (method === 'signData') return cip30Error('DataSignError', 2, p);
    if (method === 'submitTx') return cip30Error('TxSendError', 2, p);
    return cip30Error('APIError', -3, p);
  }

  window.addEventListener('message', function (event) {
    if (event.source !== window) return;
    var data = event.data;
    if (!data || data.target !== RESPONSE_TARGET) return;
    if (typeof data.nonce !== 'string') return;
    var entry = pending.get(data.nonce);
    if (!entry) return;
    pending.delete(data.nonce);
    window.clearTimeout(entry.timer);
    if (data.error) {
      entry.reject(errorForMethod(entry.method, data.error));
    } else {
      entry.resolve(data.result);
    }
  });

  function call(method, params, timeoutMs) {
    return new Promise(function (resolve, reject) {
      var nonce = makeNonce();
      var timer = window.setTimeout(function () {
        if (pending.delete(nonce)) {
          reject(errorForMethod(method, { code: method === 'signTx' ? 2 : method === 'signData' ? 2 : method === 'submitTx' ? 2 : -3, info: 'Request timed out waiting for approval' }));
        }
      }, timeoutMs || DEFAULT_TIMEOUT_MS);
      pending.set(nonce, { resolve: resolve, reject: reject, method: method, timer: timer });
      window.postMessage(
        { target: INPAGE_TARGET, type: 'CIP30_REQUEST', method: method, nonce: nonce, params: params || {} },
        window.location.origin
      );
    });
  }

  function buildApi() {
    var api = {
      getNetworkId: function () { return call('getNetworkId'); },
      getBalance: function (cbor) { return call('getBalance', { cbor: cbor || null }); },
      getUtxos: function (amount, paginate) { return call('getUtxos', { amount: amount || null, paginate: paginate || null }); },
      getCollateral: function (params) { return call('getCollateral', params || {}); },
      getUsedAddresses: function (paginate) { return call('getUsedAddresses', { paginate: paginate || null }); },
      getUnusedAddresses: function () { return call('getUnusedAddresses'); },
      getChangeAddress: function () { return call('getChangeAddress'); },
      getRewardAddresses: function () { return call('getRewardAddresses'); },
      signTx: function (txHex, partialSign) { return call('signTx', { txHex: txHex, partialSign: Boolean(partialSign) }); },
      signData: function (addr, payloadHex) { return call('signData', { addr: addr, payloadHex: payloadHex }); },
      submitTx: function (txHex) { return call('submitTx', { txHex: txHex }); },
      experimental: {
        getCollateral: function (params) { return call('getCollateral', params || {}); }
      }
    };
    return Object.freeze(api);
  }

  var ICON =
    'data:image/svg+xml;utf8,' +
    encodeURIComponent(
      '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128"><rect width="128" height="128" rx="24" fill="#0b1e3a"/><path d="M64 18c-20 6-34 22-34 44 0 4 .5 8 1.6 12C40 62 54 54 64 54c10 0 24 8 32.4 20 1.1-4 1.6-8 1.6-12 0-22-14-38-34-44z" fill="#3d6bff"/><ellipse cx="64" cy="84" rx="26" ry="18" fill="#7dd3a8"/></svg>'
    );

  function isEnabled() {
    return call('isEnabled', {}, 3000).then(
      function (result) { return Boolean(result && result.enabled); },
      function () { return false; }
    );
  }

  function enable() {
    return call('enable').then(function () { return buildApi(); });
  }

  window.cardano = window.cardano || {};
  window.cardano.daedalusBean = Object.freeze({
    name: 'Daedalus Bean',
    icon: ICON,
    apiVersion: '0.1.0',
    enable: enable,
    isEnabled: isEnabled
  });
})();
