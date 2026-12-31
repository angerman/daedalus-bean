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

  /* CIP-30 error codes (https://cips.cardano.org/cip/CIP-0030):
   * APIError: -1 InvalidRequest, -2 InternalError, -3 Refused, -4 AccountChange.
   * DataSignError: 1 ProofGeneration, 2 AddressNotPK, 3 UserDeclined.
   * TxSignError: 1 ProofGeneration, 2 UserDeclined.
   * TxSendError: 1 Refused, 2 Failure. */
  function errorForMethod(method, payload) {
    var p = payload || {};
    if (Number.isInteger(p.maxSize)) return { maxSize: p.maxSize };
    if (typeof p.code === 'number') return cip30Error(p.kind || 'APIError', p.code, p.info || p.kind);
    return cip30Error('APIError', -2, p.info || (method + ' failed'));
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

  function call(method, params, timeoutMs, accountContext) {
    return new Promise(function (resolve, reject) {
      var nonce = makeNonce();
      var timer = window.setTimeout(function () {
        if (pending.delete(nonce)) {
          reject(errorForMethod(method, { info: 'Request timed out waiting for approval' }));
        }
      }, timeoutMs || DEFAULT_TIMEOUT_MS);
      pending.set(nonce, { resolve: resolve, reject: reject, method: method, timer: timer });
      window.postMessage(
        { target: INPAGE_TARGET, type: 'CIP30_REQUEST', method: method, nonce: nonce, params: params || {}, accountContext: accountContext },
        window.location.origin
      );
    });
  }

  function hasCip95(extensions) {
    return (extensions || []).some(function (e) { return e && e.cip === 95; });
  }

  /* CIP-95 governance namespace (https://cips.cardano.org/cip/CIP-0095).
   * Only constructed when the appliance negotiated cip 95 at enable time. */
  function buildCip95Api(invoke) {
    var cip95 = {
      getPubDRepKey: function () { return invoke('cip95.getPubDRepKey'); },
      getRegisteredPubStakeKeys: function () { return invoke('cip95.getRegisteredPubStakeKeys'); },
      getUnregisteredPubStakeKeys: function () { return invoke('cip95.getUnregisteredPubStakeKeys'); },
      signData: function (addr, payloadHex) { return invoke('cip95.signData', { addr: addr, payloadHex: payloadHex }); }
    };
    return Object.freeze(cip95);
  }

  function buildApi(extensions, accountContext) {
    function invoke(method, params) {
      return call(method, params, undefined, accountContext);
    }
    var enabled = extensions.map(function (e) { return Object.freeze({ cip: e.cip }); });
    var api = {
      getNetworkId: function () { return invoke('getNetworkId'); },
      getBalance: function (cbor) { return invoke('getBalance', { cbor: cbor || null }); },
      getUtxos: function (amount, paginate) { return invoke('getUtxos', { amount: amount || null, paginate: paginate || null }); },
      getCollateral: function (params) { return invoke('getCollateral', params || {}); },
      getUsedAddresses: function (paginate) { return invoke('getUsedAddresses', { paginate: paginate || null }); },
      getUnusedAddresses: function () { return invoke('getUnusedAddresses'); },
      getChangeAddress: function () { return invoke('getChangeAddress'); },
      getRewardAddresses: function () { return invoke('getRewardAddresses'); },
      getExtensions: function () { return Promise.resolve(enabled.slice()); },
      /* CIP-95 text names getRegisteredPubStakeKeys without the namespace;
       * expose the same query at the top level and under api.cip95. */
      getRegisteredPubStakeKeys: function () {
        if (!hasCip95(enabled)) return Promise.reject(cip30Error('APIError', -1, 'CIP-95 extension is not enabled'));
        return invoke('cip95.getRegisteredPubStakeKeys');
      },
      signTx: function (txHex, partialSign) {
        if (partialSign !== undefined && typeof partialSign !== 'boolean') {
          return Promise.reject(cip30Error('APIError', -1, 'partialSign must be a boolean'));
        }
        return invoke('signTx', { txHex: txHex, partialSign: partialSign === true });
      },
      signData: function (addr, payloadHex) { return invoke('signData', { addr: addr, payloadHex: payloadHex }); },
      submitTx: function (txHex) { return invoke('submitTx', { txHex: txHex }); },
      experimental: {
        getCollateral: function (params) { return invoke('getCollateral', params || {}); }
      }
    };
    if (hasCip95(enabled)) {
      api.cip95 = buildCip95Api(invoke);
    }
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

  /* CIP-30 enable: forwards the requested extensions; the resolved API
   * carries exactly the extensions the appliance negotiated. */
  function enable(options) {
    var requested = options && Array.isArray(options.extensions) ? options.extensions : [];
    return call('enable', { extensions: requested }).then(function (result) {
      var negotiated = result && Array.isArray(result.extensions) ? result.extensions : [];
      if (!result || result.enabled !== true || typeof result.accountContext !== 'string') {
        throw cip30Error('APIError', -2, 'Missing account information');
      }
      return buildApi(negotiated, result.accountContext);
    });
  }

  window.cardano = window.cardano || {};
  window.cardano.daedalusBean = Object.freeze({
    name: 'Daedalus Bean',
    icon: ICON,
    /* CIP-30 wallet API version (distinct from this extension's package version). */
    apiVersion: '1',
    supportedExtensions: [{ cip: 95 }],
    enable: enable,
    isEnabled: isEnabled
  });
})();
