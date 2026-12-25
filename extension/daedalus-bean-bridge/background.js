/* Daedalus Bean — background service worker (zero-key relay).
 *
 * Stores ONLY (a) the appliance HTTPS origin and (b) per-dApp-origin
 * approvals in chrome.storage.local. It holds no wallet material of any
 * kind and cannot sign: read calls proxy to the appliance, and signing or
 * submission calls open the appliance's origin-bound approval page
 * (/cip30/approve?req=<id>), where a human approves with a hardware wallet
 * or testnet vault connected to the Daedalus web app on the appliance.
 */
(function () {
  'use strict';

  var STORAGE_APPLIANCE_ORIGIN = 'daedalusBean.applianceOrigin';
  var STORAGE_ALLOW_LOCALHOST = 'daedalusBean.allowLocalhostDev';
  var STORAGE_APPROVED_ORIGINS = 'daedalusBean.approvedDAppOrigins';

  var READ_METHODS = [
    'getNetworkId', 'getBalance', 'getUtxos', 'getCollateral',
    'getUsedAddresses', 'getUnusedAddresses', 'getChangeAddress', 'getRewardAddresses'
  ];
  var SIGNING_METHODS = ['signTx', 'signData', 'submitTx'];
  var ALL_METHODS = ['enable', 'isEnabled'].concat(READ_METHODS, SIGNING_METHODS);

  var APPROVAL_TIMEOUT_MS =
    typeof globalThis !== 'undefined' && globalThis.__DB_TIMEOUT_MS__ ? globalThis.__DB_TIMEOUT_MS__ : 180000;
  var APPROVAL_POLL_MS =
    typeof globalThis !== 'undefined' && globalThis.__DB_POLL_MS__ ? globalThis.__DB_POLL_MS__ : 2000;

  function cip30Error(kind, code, info) {
    return { kind: kind, code: code, info: String(info || kind) };
  }

  function declinedError(method) {
    if (method === 'signTx') return cip30Error('TxSignError', 2, 'User declined signing');
    if (method === 'signData') return cip30Error('DataSignError', 2, 'User declined signing');
    if (method === 'submitTx') return cip30Error('TxSendError', 2, 'User declined submission');
    return cip30Error('APIError', -3, 'User declined');
  }

  function invalidRequest(info) {
    return cip30Error('APIError', -4, info);
  }

  function isLocalhost(hostname) {
    return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]' || hostname === '::1';
  }

  /* Strict appliance origin: https only, except http://localhost when the
   * explicit dev flag is on. Origin only — no credentials, path, query, hash. */
  function validateApplianceOrigin(raw, allowLocalhostDev) {
    if (typeof raw !== 'string' || raw.trim() === '') {
      throw invalidRequest('Appliance origin is required');
    }
    var url;
    try {
      url = new URL(raw.trim());
    } catch (e) {
      throw invalidRequest('Appliance origin is not a valid URL');
    }
    if (url.username || url.password) throw invalidRequest('Appliance origin must not contain credentials');
    if (url.search || url.hash) throw invalidRequest('Appliance origin must not contain a query or fragment');
    if (url.pathname !== '/' && url.pathname !== '') {
      throw invalidRequest('Appliance origin must be an origin, not a path');
    }
    if (url.protocol === 'https:') return url.origin;
    if (url.protocol === 'http:' && allowLocalhostDev && isLocalhost(url.hostname)) {
      return url.origin;
    }
    throw invalidRequest('Appliance origin must use https:// (http:// is allowed only for explicit localhost dev)');
  }

  function validateDAppOrigin(raw) {
    if (typeof raw !== 'string') throw invalidRequest('dApp origin is required');
    var url;
    try {
      url = new URL(raw);
    } catch (e) {
      throw invalidRequest('dApp origin is not a valid URL');
    }
    if (url.origin !== raw && raw !== url.origin + '/') {
      throw invalidRequest('dApp origin must be an origin');
    }
    if (url.protocol !== 'https:' && url.protocol !== 'http:') {
      throw invalidRequest('dApp origin must be http(s)');
    }
    return url.origin;
  }

  function storageGet(keys) {
    return new Promise(function (resolve) {
      chrome.storage.local.get(keys, function (items) { resolve(items || {}); });
    });
  }

  function storageSet(values) {
    return new Promise(function (resolve) {
      chrome.storage.local.set(values, function () { resolve(); });
    });
  }

  function getApplianceOrigin() {
    return storageGet([STORAGE_APPLIANCE_ORIGIN, STORAGE_ALLOW_LOCALHOST]).then(function (items) {
      var origin = items[STORAGE_APPLIANCE_ORIGIN];
      if (!origin) throw invalidRequest('Daedalus Bean appliance origin is not configured');
      return validateApplianceOrigin(origin, Boolean(items[STORAGE_ALLOW_LOCALHOST]));
    });
  }

  function getApprovedOrigins() {
    return storageGet([STORAGE_APPROVED_ORIGINS]).then(function (items) {
      var list = items[STORAGE_APPROVED_ORIGINS];
      return Array.isArray(list) ? list : [];
    });
  }

  function approveOrigin(origin) {
    return getApprovedOrigins().then(function (list) {
      if (list.indexOf(origin) === -1) list.push(origin);
      var values = {};
      values[STORAGE_APPROVED_ORIGINS] = list;
      return storageSet(values);
    });
  }

  function revokeOrigin(origin) {
    return getApprovedOrigins().then(function (list) {
      var values = {};
      values[STORAGE_APPROVED_ORIGINS] = list.filter(function (o) { return o !== origin; });
      return storageSet(values);
    });
  }

  function isApproved(origin) {
    return getApprovedOrigins().then(function (list) { return list.indexOf(origin) !== -1; });
  }

  function applianceFetch(path, options) {
    var origin = options.applianceOrigin;
    var headers = {
      'X-Daedalus-Request': '1',
      Accept: 'application/json'
    };
    if (options.dAppOrigin) headers['X-CIP30-DApp-Origin'] = options.dAppOrigin;
    var init = {
      method: options.method || 'GET',
      headers: headers,
      credentials: 'include'
    };
    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(options.body);
    }
    return fetch(origin + path, init).then(function (response) {
      return response.json().catch(function () { return {}; }).then(function (body) {
        if (!response.ok) {
          var message = (body && (body.message || body.info)) || 'Appliance request failed (' + response.status + ')';
          throw cip30Error('APIError', -1, message);
        }
        return body;
      });
    });
  }

  function openApprovalWindow(url) {
    return new Promise(function (resolve) {
      if (typeof chrome !== 'undefined' && chrome.windows && chrome.windows.create) {
        chrome.windows.create({ url: url, type: 'popup', width: 520, height: 780 }, function () { resolve(); });
      } else if (typeof chrome !== 'undefined' && chrome.tabs && chrome.tabs.create) {
        chrome.tabs.create({ url: url }, function () { resolve(); });
      } else {
        resolve();
      }
    });
  }

  function waitForApproval(applianceOrigin, requestId, dAppOrigin) {
    return new Promise(function (resolve, reject) {
      var deadline = Date.now() + APPROVAL_TIMEOUT_MS;
      function poll() {
        applianceFetch('/api/cip30/requests/' + encodeURIComponent(requestId), {
          applianceOrigin: applianceOrigin,
          dAppOrigin: dAppOrigin
        }).then(function (body) {
          var status = body && body.status;
          if (status === 'approved') { resolve(body); return; }
          if (status === 'rejected' || status === 'expired' || status === 'declined') {
            reject(declinedError('enable'));
            return;
          }
          if (Date.now() >= deadline) { reject(declinedError('enable')); return; }
          setTimeout(poll, APPROVAL_POLL_MS);
        }, function (err) {
          if (Date.now() >= deadline) { reject(err); return; }
          setTimeout(poll, APPROVAL_POLL_MS);
        });
      }
      poll();
    });
  }

  /* Create an approval request on the appliance, open its approval page,
   * and wait for the human decision (180s timeout by default). */
  function requestApproval(method, params, dAppOrigin, applianceOrigin) {
    return applianceFetch('/api/cip30/requests', {
      method: 'POST',
      applianceOrigin: applianceOrigin,
      dAppOrigin: dAppOrigin,
      body: { method: method, dAppOrigin: dAppOrigin, params: params || {} }
    }).then(function (body) {
      var requestId = body && (body.id || body.requestId);
      if (!requestId) throw cip30Error('APIError', -1, 'Appliance did not return an approval request id');
      var approveUrl = applianceOrigin + '/cip30/approve?req=' + encodeURIComponent(requestId);
      return openApprovalWindow(approveUrl).then(function () {
        return waitForApproval(applianceOrigin, requestId, dAppOrigin);
      });
    }).catch(function (err) {
      if (err && err.kind) throw err;
      throw declinedError(method);
    }).then(function (resolution) {
      return resolution && resolution.result !== undefined ? resolution.result : resolution;
    }, function (err) {
      /* Map a bare decline from waitForApproval onto the calling method. */
      if (err && err.code === -3 && method !== 'enable') throw declinedError(method);
      throw err;
    });
  }

  function handleCip30Request(message, sender) {
    var method = message.method;
    var params = message.params || {};
    var dAppOrigin;
    try {
      var senderOrigin = sender && sender.tab && sender.tab.url ? new URL(sender.tab.url).origin : null;
      /* Origin scoping: never trust a content-script-claimed origin that
       * disagrees with the tab the message really came from. */
      if (senderOrigin && message.dAppOrigin && senderOrigin !== message.dAppOrigin) {
        return Promise.reject(invalidRequest('dApp origin does not match sender tab origin'));
      }
      dAppOrigin = validateDAppOrigin(senderOrigin || message.dAppOrigin);
    } catch (err) {
      return Promise.reject(err && err.kind ? err : invalidRequest('Invalid dApp origin'));
    }

    if (ALL_METHODS.indexOf(method) === -1) {
      return Promise.reject(invalidRequest('Unknown CIP-30 method: ' + method));
    }

    return getApplianceOrigin().then(function (applianceOrigin) {
      if (method === 'isEnabled') {
        return isApproved(dAppOrigin).then(function (ok) { return { enabled: ok }; });
      }
      if (method === 'enable') {
        return isApproved(dAppOrigin).then(function (ok) {
          if (ok) return { enabled: true };
          return requestApproval('enable', params, dAppOrigin, applianceOrigin).then(function () {
            return approveOrigin(dAppOrigin);
          }).then(function () { return { enabled: true }; });
        });
      }
      return isApproved(dAppOrigin).then(function (ok) {
        if (!ok) throw declinedError(method);
        if (READ_METHODS.indexOf(method) !== -1) {
          return applianceFetch('/api/cip30/' + method, {
            method: 'POST',
            applianceOrigin: applianceOrigin,
            dAppOrigin: dAppOrigin,
            body: params
          }).then(function (body) {
            return body && body.result !== undefined ? body.result : body;
          });
        }
        return requestApproval(method, params, dAppOrigin, applianceOrigin);
      });
    });
  }

  function handlePopupMessage(message) {
    if (message.type === 'GET_SETTINGS') {
      return Promise.all([
        storageGet([STORAGE_APPLIANCE_ORIGIN, STORAGE_ALLOW_LOCALHOST]),
        getApprovedOrigins()
      ]).then(function (results) {
        return {
          applianceOrigin: results[0][STORAGE_APPLIANCE_ORIGIN] || '',
          allowLocalhostDev: Boolean(results[0][STORAGE_ALLOW_LOCALHOST]),
          approvedOrigins: results[1]
        };
      });
    }
    if (message.type === 'SET_APPLIANCE_ORIGIN') {
      var origin = validateApplianceOrigin(message.applianceOrigin, Boolean(message.allowLocalhostDev));
      var values = {};
      values[STORAGE_APPLIANCE_ORIGIN] = origin;
      values[STORAGE_ALLOW_LOCALHOST] = Boolean(message.allowLocalhostDev);
      return storageSet(values).then(function () { return { applianceOrigin: origin }; });
    }
    if (message.type === 'TEST_CONNECTION') {
      return getApplianceOrigin().then(function (applianceOrigin) {
        return applianceFetch('/api/cip30/ping', { applianceOrigin: applianceOrigin }).then(function (body) {
          return { ok: true, applianceOrigin: applianceOrigin, body: body };
        });
      });
    }
    if (message.type === 'LIST_APPROVED_ORIGINS') {
      return getApprovedOrigins().then(function (list) { return { approvedOrigins: list }; });
    }
    if (message.type === 'REVOKE_ORIGIN') {
      var target = validateDAppOrigin(message.origin);
      return revokeOrigin(target).then(function () { return { revoked: target }; });
    }
    return Promise.reject(invalidRequest('Unknown message type'));
  }

  function toWireError(err) {
    if (err && err.kind && typeof err.code === 'number') return err;
    return cip30Error('APIError', -1, (err && err.message) || String(err));
  }

  if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.onMessage) {
    chrome.runtime.onMessage.addListener(function (message, sender, sendResponse) {
      if (!message || typeof message.type !== 'string') return false;
      var promise = Promise.resolve().then(function () {
        return message.type === 'CIP30_REQUEST'
          ? handleCip30Request(message, sender)
          : handlePopupMessage(message);
      });
      promise.then(
        function (result) { sendResponse({ ok: true, result: result }); },
        function (err) { sendResponse({ ok: false, error: toWireError(err) }); }
      );
      return true;
    });
  }

  var api = {
    READ_METHODS: READ_METHODS,
    SIGNING_METHODS: SIGNING_METHODS,
    ALL_METHODS: ALL_METHODS,
    STORAGE_KEYS: [STORAGE_APPLIANCE_ORIGIN, STORAGE_ALLOW_LOCALHOST, STORAGE_APPROVED_ORIGINS],
    validateApplianceOrigin: validateApplianceOrigin,
    validateDAppOrigin: validateDAppOrigin,
    declinedError: declinedError,
    handleCip30Request: handleCip30Request,
    handlePopupMessage: handlePopupMessage
  };
  if (typeof globalThis !== 'undefined') {
    globalThis.__DAEDALUS_BEAN_BACKGROUND__ = api;
  }
})();
