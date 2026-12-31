/* Daedalus Bean — content-script relay (isolated world).
 *
 * Injects inpage.js into the page, then relays CIP-30 requests between the
 * page and the background service worker. Validates message shape, nonce,
 * source, and origin before forwarding; never reads page data itself.
 */
(function () {
  'use strict';
  if (window.__daedalusBeanContentInjected) return;
  window.__daedalusBeanContentInjected = true;

  var INPAGE_TARGET = 'daedalus-bean-inpage';
  var RESPONSE_TARGET = 'daedalus-bean-inpage-response';
  var ALLOWED_METHODS = [
    'enable', 'isEnabled', 'getNetworkId', 'getBalance', 'getUtxos',
    'getCollateral', 'getUsedAddresses', 'getUnusedAddresses',
    'getChangeAddress', 'getRewardAddresses', 'getExtensions',
    'getRegisteredPubStakeKeys',
    'cip95.getPubDRepKey', 'cip95.getRegisteredPubStakeKeys',
    'cip95.getUnregisteredPubStakeKeys', 'cip95.signData',
    'signTx', 'signData', 'submitTx'
  ];

  function injectInpage() {
    var script = document.createElement('script');
    script.src = chrome.runtime.getURL('inpage.js');
    script.async = false;
    script.addEventListener('load', function () { script.remove(); });
    (document.head || document.documentElement).appendChild(script);
  }

  function isValidRequest(data) {
    return (
      data &&
      data.target === INPAGE_TARGET &&
      data.type === 'CIP30_REQUEST' &&
      typeof data.method === 'string' &&
      ALLOWED_METHODS.indexOf(data.method) !== -1 &&
      typeof data.nonce === 'string' &&
      data.nonce.length >= 8 &&
      data.params !== null &&
      typeof data.params === 'object'
    );
  }

  window.addEventListener('message', function (event) {
    if (event.source !== window) return;
    if (event.origin !== window.location.origin) return;
    var data = event.data;
    if (!isValidRequest(data)) return;

    chrome.runtime.sendMessage(
      {
        type: 'CIP30_REQUEST',
        method: data.method,
        nonce: data.nonce,
        params: data.params,
        accountContext: data.accountContext,
        dAppOrigin: window.location.origin
      },
      function (response) {
        var payload;
        if (chrome.runtime.lastError) {
          payload = {
            target: RESPONSE_TARGET,
            nonce: data.nonce,
            error: { kind: 'APIError', code: -2, info: String(chrome.runtime.lastError.message || chrome.runtime.lastError) }
          };
        } else if (!response || response.ok !== true) {
          payload = {
            target: RESPONSE_TARGET,
            nonce: data.nonce,
            error: (response && response.error) || { kind: 'APIError', code: -2, info: 'No response from Daedalus Bean background' }
          };
        } else {
          payload = { target: RESPONSE_TARGET, nonce: data.nonce, result: response.result };
        }
        window.postMessage(payload, window.location.origin);
      }
    );
  });

  injectInpage();
})();
