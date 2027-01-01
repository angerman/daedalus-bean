/* Daedalus Bean — background service worker (zero-key relay).
 *
 * Stores ONLY (a) the appliance HTTPS origin and (b) per-dApp-origin
 * approvals in chrome.storage.local. Revocable CIP-30 grant tokens issued
 * by the appliance at enable() time live per (origin, network) in memory
 * and chrome.storage.session ONLY — never chrome.storage.local or
 * localStorage — and are sent as X-CIP30-Grant-Token on subsequent
 * appliance calls (cleared on 401/403). It holds no wallet material of any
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
  var SIGNING_METHODS = ['signTx', 'signData', 'submitTx', 'cip95.signData'];
  var CIP95_READ_METHODS = [
    'getExtensions',
    'cip95.getPubDRepKey', 'cip95.getRegisteredPubStakeKeys', 'cip95.getUnregisteredPubStakeKeys',
    /* CIP-95 text names getRegisteredPubStakeKeys without the namespace. */
    'getRegisteredPubStakeKeys'
  ];
  var ALL_METHODS = ['enable', 'isEnabled'].concat(READ_METHODS, CIP95_READ_METHODS, SIGNING_METHODS);

  /* Extensions this bridge can carry end to end (appliance + web-shim + backend). */
  var SUPPORTED_EXTENSIONS = [{ cip: 95 }];
  var STORAGE_ENABLED_EXTENSIONS = 'daedalusBean.enabledExtensions';

  /* Revocable appliance grant tokens: session storage only (see header). */
  var STORAGE_GRANT_TOKENS = 'daedalusBean.cip30GrantTokens';
  var grantTokensMemory = {};

  var APPROVAL_TIMEOUT_MS =
    typeof globalThis !== 'undefined' && globalThis.__DB_TIMEOUT_MS__ ? globalThis.__DB_TIMEOUT_MS__ : 180000;
  var APPROVAL_POLL_MS =
    typeof globalThis !== 'undefined' && globalThis.__DB_POLL_MS__ ? globalThis.__DB_POLL_MS__ : 2000;

  /* CIP-30 error codes (https://cips.cardano.org/cip/CIP-0030):
   * APIError: -1 InvalidRequest, -2 InternalError, -3 Refused, -4 AccountChange.
   * DataSignError: 1 ProofGeneration, 2 AddressNotPK, 3 UserDeclined.
   * TxSignError: 1 ProofGeneration, 2 UserDeclined.
   * TxSendError: 1 Refused, 2 Failure. */
  function cip30Error(kind, code, info) {
    return { kind: kind, code: code, info: String(info || kind) };
  }

  function declinedError(method) {
    if (method === 'signTx') return cip30Error('TxSignError', 2, 'User declined signing');
    if (method === 'signData' || method === 'cip95.signData') {
      return cip30Error('DataSignError', 3, 'User declined signing');
    }
    if (method === 'submitTx') return cip30Error('TxSendError', 1, 'User declined submission');
    return cip30Error('APIError', -3, 'User declined');
  }

  function invalidRequest(info) {
    return cip30Error('APIError', -1, info);
  }

  function internalError(info) {
    return cip30Error('APIError', -2, info);
  }

  function accountChanged(info) {
    return cip30Error('APIError', -4, info || 'Account has changed; call enable() to reconnect');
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

  function grantTokenKey(origin, network) {
    return origin + '|' + (network === undefined || network === null ? '' : String(network));
  }

  function sessionStorageAvailable() {
    return typeof chrome !== 'undefined' && chrome.storage && chrome.storage.session &&
      typeof chrome.storage.session.get === 'function' &&
      typeof chrome.storage.session.set === 'function';
  }

  function sessionGet(keys) {
    return new Promise(function (resolve) {
      if (!sessionStorageAvailable()) { resolve({}); return; }
      try {
        var maybePromise = chrome.storage.session.get(keys, function (items) { resolve(items || {}); });
        if (maybePromise && typeof maybePromise.then === 'function') {
          maybePromise.then(function (items) { resolve(items || {}); }, function () { resolve({}); });
        }
      } catch (err) { resolve({}); }
    });
  }

  function sessionSet(values) {
    return new Promise(function (resolve) {
      if (!sessionStorageAvailable()) { resolve(); return; }
      try {
        var maybePromise = chrome.storage.session.set(values, function () { resolve(); });
        if (maybePromise && typeof maybePromise.then === 'function') {
          maybePromise.then(function () { resolve(); }, function () { resolve(); });
        }
      } catch (err) { resolve(); }
    });
  }

  function persistGrantTokens() {
    var snapshot = {};
    Object.keys(grantTokensMemory).forEach(function (key) { snapshot[key] = grantTokensMemory[key]; });
    var values = {};
    values[STORAGE_GRANT_TOKENS] = snapshot;
    return sessionSet(values);
  }

  async function getGrantToken(origin, network) {
    var specific = grantTokenKey(origin, network);
    if (grantTokensMemory[specific]) return grantTokensMemory[specific];
    if (sessionStorageAvailable()) {
      var items = await sessionGet([STORAGE_GRANT_TOKENS]);
      var stored = items[STORAGE_GRANT_TOKENS];
      if (stored && typeof stored === 'object' && !Array.isArray(stored)) {
        Object.keys(stored).forEach(function (key) {
          if (typeof stored[key] === 'string' && stored[key] && !grantTokensMemory[key]) {
            grantTokensMemory[key] = stored[key];
          }
        });
      }
    }
    if (grantTokensMemory[specific]) return grantTokensMemory[specific];
    /* Fallback: a grant captured before the network was known (enable),
     * retained on promote as the origin's last-known grant. */
    var fallbackToken = grantTokensMemory[grantTokenKey(origin)] || null;
    if (fallbackToken) return fallbackToken;
    /* Network not yet known (e.g. the initial getNetworkId lookup of a
     * fresh request, after promote moved the fallback to a
     * network-specific key and the worker restarted): resolve any stored
     * grant for this origin so the authenticated lookup can attach it. */
    if (network === undefined || network === null || network === '') {
      var prefix = origin + '|';
      var keys = Object.keys(grantTokensMemory);
      for (var i = 0; i < keys.length; i++) {
        if (keys[i].indexOf(prefix) === 0 && keys[i].length > prefix.length &&
            grantTokensMemory[keys[i]]) {
          return grantTokensMemory[keys[i]];
        }
      }
    }
    return null;
  }

  async function setGrantToken(origin, network, token) {
    if (typeof token !== 'string' || !token) return;
    grantTokensMemory[grantTokenKey(origin, network)] = token;
    /* Keep the fallback in sync as the origin's last-known grant so
     * unknown-network lookups resolve it (see getGrantToken). */
    if (network !== undefined && network !== null && network !== '') {
      grantTokensMemory[grantTokenKey(origin)] = token;
    }
    await persistGrantTokens();
  }

  async function clearGrantToken(origin, network) {
    if (network === undefined || network === null || network === '') {
      /* Unknown network: the replayed token may live under any
       * network-specific key (found via the getGrantToken scan), so
       * clear every grant for this origin rather than leaving a dead
       * token behind to be replayed again. */
      await clearGrantTokensForOrigin(origin);
      return;
    }
    delete grantTokensMemory[grantTokenKey(origin, network)];
    delete grantTokensMemory[grantTokenKey(origin)];
    await persistGrantTokens();
  }

  async function clearGrantTokensForOrigin(origin) {
    Object.keys(grantTokensMemory).forEach(function (key) {
      if (key.indexOf(origin + '|') === 0) delete grantTokensMemory[key];
    });
    await persistGrantTokens();
  }

  async function clearAllGrantTokens() {
    Object.keys(grantTokensMemory).forEach(function (key) { delete grantTokensMemory[key]; });
    await persistGrantTokens();
  }

  /* Key a pre-network grant under its (origin, network) key once known.
   * The fallback key is RETAINED as the origin's last-known grant: every
   * fresh request starts with an unknown network, and its initial
   * authenticated lookup (getNetworkId) must still find a token to attach
   * (see getGrantToken). Deleting it here left that lookup unauthenticated. */
  async function promoteGrantToken(origin, network) {
    var fallback = grantTokenKey(origin);
    if (grantTokensMemory[fallback]) {
      grantTokensMemory[grantTokenKey(origin, network)] = grantTokensMemory[fallback];
      await persistGrantTokens();
    }
  }

  /* Tokens ride the JSON body: top level, under `result`, or under
   * `request` (the appliance repeats request fields there). */
  function extractToken(body, field) {
    if (!body || typeof body !== 'object') return null;
    var candidates = [
      body[field],
      body.result && body.result[field],
      body.request && body.request[field],
      body.request && body.request.result && body.request.result[field]
    ];
    for (var i = 0; i < candidates.length; i++) {
      if (typeof candidates[i] === 'string' && candidates[i]) return candidates[i];
    }
    return null;
  }

  async function captureGrantToken(body, origin, network) {
    if (!origin) return null;
    var token = extractToken(body, 'grantToken');
    if (token) await setGrantToken(origin, network, token);
    return token;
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

  function wireError(body, fallback) {
    var error = body && (body.error || body);
    if (error && Number.isInteger(error.maxSize) && error.maxSize > 0) {
      return { maxSize: error.maxSize };
    }
    if (error && Number.isInteger(error.code)) {
      return cip30Error(error.kind || 'APIError', error.code, error.info || error.message);
    }
    return internalError(fallback);
  }

  async function applianceFetch(path, options) {
    var headers = { 'X-Daedalus-Request': '1', Accept: 'application/json' };
    if (options.dAppOrigin) headers['X-CIP30-DApp-Origin'] = options.dAppOrigin;
    if (options.grantToken) headers['X-CIP30-Grant-Token'] = options.grantToken;
    if (options.pollToken) headers['X-CIP30-Poll-Token'] = options.pollToken;
    var init = { method: options.method || 'GET', headers: headers, credentials: 'include' };
    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(options.body);
    }
    var response, body;
    try {
      response = await fetch(options.applianceOrigin + path, init);
      body = await response.json();
    } catch (err) {
      throw internalError('Appliance did not return a readable response');
    }
    if (!response.ok) {
      var failure = wireError(body, 'Appliance request failed (' + response.status + ')');
      /* Non-enumerable: the HTTP status must not leak into the CIP-30 error
       * envelope delivered to the dApp. */
      Object.defineProperty(failure, 'status', { value: response.status, enumerable: false });
      /* Invalid/revoked grant: drop the cached token so the next enable()
       * approval issues a fresh one instead of replaying a dead grant. */
      if ((response.status === 401 || response.status === 403) &&
          options.grantToken && options.dAppOrigin) {
        await clearGrantToken(options.dAppOrigin, options.network);
      }
      throw failure;
    }
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      throw internalError('Malformed appliance response');
    }
    await captureGrantToken(body, options.dAppOrigin, options.network);
    return body;
  }

  function isHex(value) {
    return typeof value === 'string' && value.length % 2 === 0 && /^[0-9a-f]+$/i.test(value);
  }

  function isHash(value) {
    return isHex(value) && value.length === 64;
  }

  // Check the public wire type here. Transaction and signature processing
  // belong to the appliance and never run in this relay.
  function checkedResult(method, value) {
    var valid = false;
    switch (method) {
      case 'enable':
        valid = value && value.enabled === true && Array.isArray(value.extensions) &&
          value.extensions.every(function (ext) { return ext && Number.isInteger(ext.cip); });
        break;
      case 'getNetworkId':
        valid = Number.isSafeInteger(value) && value >= 0;
        break;
      case 'getUtxos':
      case 'getCollateral':
        valid = value === null || (Array.isArray(value) && value.every(isHex));
        break;
      case 'getUsedAddresses':
      case 'getUnusedAddresses':
      case 'getRewardAddresses':
        valid = Array.isArray(value) && value.every(isHex);
        break;
      case 'getChangeAddress':
      case 'getBalance':
      case 'signTx':
        valid = isHex(value);
        break;
      case 'cip95.getPubDRepKey':
      case 'submitTx':
        valid = isHash(value);
        break;
      case 'cip95.getRegisteredPubStakeKeys':
      case 'cip95.getUnregisteredPubStakeKeys':
      case 'getRegisteredPubStakeKeys':
        valid = Array.isArray(value) && value.every(isHash);
        break;
      case 'signData':
      case 'cip95.signData':
        valid = value && isHex(value.signature) && isHex(value.key);
        break;
    }
    if (!valid) throw internalError('Malformed appliance result for ' + method);
    return value;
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

  /* Negotiate CIP-30 extensions: the enabled set is the requested
   * subset of SUPPORTED_EXTENSIONS (unknown cips are dropped, never failed). */
  function negotiateExtensions(requested) {
    var list = Array.isArray(requested) ? requested : [];
    var out = [];
    list.forEach(function (entry) {
      var cip = entry && typeof entry.cip === 'number' ? entry.cip : NaN;
      if (SUPPORTED_EXTENSIONS.some(function (s) { return s.cip === cip; }) &&
          !out.some(function (s) { return s.cip === cip; })) {
        out.push({ cip: cip });
      }
    });
    return out;
  }

  function getEnabledExtensions(origin) {
    return storageGet([STORAGE_ENABLED_EXTENSIONS]).then(function (items) {
      var map = items[STORAGE_ENABLED_EXTENSIONS];
      if (!map || typeof map !== 'object') return [];
      var list = map[origin];
      return Array.isArray(list) ? list.filter(function (e) { return e && typeof e.cip === 'number'; }) : [];
    });
  }

  function setEnabledExtensions(origin, extensions) {
    return storageGet([STORAGE_ENABLED_EXTENSIONS]).then(function (items) {
      var map = items[STORAGE_ENABLED_EXTENSIONS];
      if (!map || typeof map !== 'object' || Array.isArray(map)) map = {};
      var values = {};
      map[origin] = extensions;
      values[STORAGE_ENABLED_EXTENSIONS] = map;
      return storageSet(values).then(function () { return extensions; });
    });
  }

  async function requestApproval(method, params, dAppOrigin, applianceOrigin, approvalOptions) {
    var network = approvalOptions && approvalOptions.network;
    var grantToken = await getGrantToken(dAppOrigin, network);
    var created = await applianceFetch('/api/cip30/requests', {
      method: 'POST',
      applianceOrigin: applianceOrigin,
      dAppOrigin: dAppOrigin,
      grantToken: grantToken,
      network: network,
      body: { method: method, dAppOrigin: dAppOrigin, params: params }
    });
    var id = created.id || created.requestId;
    if (typeof id !== 'string' || !id) throw internalError('Missing approval request id');
    var pollToken = extractToken(created, 'pollToken');
    await openApprovalWindow(applianceOrigin + '/cip30/approve?req=' + encodeURIComponent(id));
    var deadline = Date.now() + APPROVAL_TIMEOUT_MS;
    while (Date.now() < deadline) {
      var body = await applianceFetch('/api/cip30/requests/' + encodeURIComponent(id), {
        applianceOrigin: applianceOrigin,
        dAppOrigin: dAppOrigin,
        grantToken: grantToken || (await getGrantToken(dAppOrigin, network)),
        pollToken: pollToken,
        network: network
      });
      switch (body.status) {
        case 'approved': return checkedResult(method, body.result);
        case 'declined':
        case 'rejected': throw declinedError(method);
        case 'failed': throw wireError(body, 'Appliance could not complete the request');
        case 'expired': throw internalError('Approval expired');
        case 'pending': break;
        default: throw internalError('Invalid approval status');
      }
      await new Promise(function (resolve) { setTimeout(resolve, APPROVAL_POLL_MS); });
    }
    throw internalError('Approval timed out');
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

    return getApplianceOrigin().then(async function (applianceOrigin) {
      var knownNetwork;
      async function rpc(name, args) {
        var grantToken = await getGrantToken(dAppOrigin, knownNetwork);
        var body = await applianceFetch('/api/cip30/' + name, {
          method: 'POST',
          applianceOrigin: applianceOrigin,
          dAppOrigin: dAppOrigin,
          grantToken: grantToken,
          network: knownNetwork,
          body: args
        });
        return checkedResult(name, body.result);
      }

      var approved = await isApproved(dAppOrigin);
      if (method === 'isEnabled') return { enabled: approved };
      if (!approved && method !== 'enable') throw cip30Error('APIError', -3, 'Not connected');
      var enabled = await getEnabledExtensions(dAppOrigin);
      if (method === 'enable') {
        var requested = negotiateExtensions(params.extensions);
        var upgrade = requested.some(function (ext) {
          return !enabled.some(function (e) { return e.cip === ext.cip; });
        });
        // Refresh a remembered grant on the appliance, too. Its negotiated
        // extension state may have gone away when the service restarted.
        var grant = approved && !upgrade
          ? await rpc('enable', { extensions: requested })
          : await requestApproval('enable', { extensions: requested }, dAppOrigin, applianceOrigin);
        enabled = requested.filter(function (ext) {
          return grant.extensions.some(function (e) { return e.cip === ext.cip; });
        });
      } else if ((method.indexOf('cip95.') === 0 || method === 'getRegisteredPubStakeKeys') &&
                 !enabled.some(function (e) { return e.cip === 95; })) {
        throw cip30Error('APIError', -3, 'CIP-95 extension is not enabled for this origin');
      }

      // Each enabled API instance keeps its own snapshot of public account
      // identifiers in memory. It survives worker restarts without storing
      // wallet addresses in extension storage. Address order is immaterial.
      var network = await rpc('getNetworkId', {});
      knownNetwork = network;
      await promoteGrantToken(dAppOrigin, network);
      var rewards = await rpc('getRewardAddresses', {});
      var context = JSON.stringify([network, rewards.slice().sort()]);
      if (method === 'enable') {
        await setEnabledExtensions(dAppOrigin, enabled);
        await approveOrigin(dAppOrigin);
        return { enabled: true, extensions: enabled, accountContext: context };
      }
      if (message.accountContext !== context) throw accountChanged();
      if (method === 'getExtensions') return enabled;
      if (method === 'getNetworkId') return network;
      if (method === 'getRewardAddresses') return rewards;
      if (SIGNING_METHODS.indexOf(method) !== -1) {
        return requestApproval(method, params, dAppOrigin, applianceOrigin, { network: network });
      }
      return rpc(method, params);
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
      return storageGet([STORAGE_APPLIANCE_ORIGIN]).then(function (stored) {
        var applianceChanged = stored[STORAGE_APPLIANCE_ORIGIN] !== origin;
        if (applianceChanged) {
          values[STORAGE_APPROVED_ORIGINS] = [];
          values[STORAGE_ENABLED_EXTENSIONS] = {};
        }
        return storageSet(values).then(function () {
          return applianceChanged ? clearAllGrantTokens() : null;
        }).then(function () { return { applianceOrigin: origin }; });
      });
    }
    if (message.type === 'TEST_CONNECTION') {
      return getApplianceOrigin().then(function (applianceOrigin) {
        return applianceFetch('/api/cip30/ping', { applianceOrigin: applianceOrigin }).then(function (body) {
          if (body.ok !== true || body.apiVersion !== '1') throw internalError('Unexpected appliance response');
          return { ok: true, applianceOrigin: applianceOrigin, body: body };
        });
      });
    }
    if (message.type === 'LIST_APPROVED_ORIGINS') {
      return getApprovedOrigins().then(function (list) { return { approvedOrigins: list }; });
    }
    if (message.type === 'REVOKE_ORIGIN') {
      var target = validateDAppOrigin(message.origin);
      return revokeOrigin(target).then(function () {
        return setEnabledExtensions(target, []);
      }).then(function () {
        return clearGrantTokensForOrigin(target);
      }).then(function () { return { revoked: target }; });
    }
    return Promise.reject(invalidRequest('Unknown message type'));
  }

  function toWireError(err) {
    if (err && Number.isInteger(err.maxSize)) return { maxSize: err.maxSize };
    if (err && err.kind && typeof err.code === 'number') return err;
    return internalError((err && err.message) || String(err));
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
    CIP95_READ_METHODS: CIP95_READ_METHODS,
    SIGNING_METHODS: SIGNING_METHODS,
    ALL_METHODS: ALL_METHODS,
    SUPPORTED_EXTENSIONS: SUPPORTED_EXTENSIONS,
    STORAGE_KEYS: [STORAGE_APPLIANCE_ORIGIN, STORAGE_ALLOW_LOCALHOST, STORAGE_APPROVED_ORIGINS, STORAGE_ENABLED_EXTENSIONS],
    validateApplianceOrigin: validateApplianceOrigin,
    validateDAppOrigin: validateDAppOrigin,
    declinedError: declinedError,
    invalidRequest: invalidRequest,
    internalError: internalError,
    accountChanged: accountChanged,
    negotiateExtensions: negotiateExtensions,
    extractToken: extractToken,
    getGrantToken: getGrantToken,
    clearGrantToken: clearGrantToken,
    GRANT_TOKEN_STORAGE_KEY: STORAGE_GRANT_TOKENS,
    handleCip30Request: handleCip30Request,
    handlePopupMessage: handlePopupMessage
  };
  if (typeof globalThis !== 'undefined') {
    globalThis.__DAEDALUS_BEAN_BACKGROUND__ = api;
  }
})();
