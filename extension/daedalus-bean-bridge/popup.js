/* Daedalus Bean — popup controller. CSP-safe: external script only,
 * addEventListener only, textContent only (never innerHTML with data). */
(function () {
  'use strict';

  var form = document.getElementById('settings-form');
  var originInput = document.getElementById('appliance-origin');
  var localhostInput = document.getElementById('allow-localhost');
  var testButton = document.getElementById('test-button');
  var statusEl = document.getElementById('status');
  var listEl = document.getElementById('approved-origins');
  var emptyEl = document.getElementById('no-origins');

  function setStatus(message, kind) {
    statusEl.textContent = message || '';
    statusEl.className = 'status' + (kind ? ' ' + kind : '');
  }

  function send(message) {
    return new Promise(function (resolve, reject) {
      chrome.runtime.sendMessage(message, function (response) {
        if (chrome.runtime.lastError) {
          reject(new Error(chrome.runtime.lastError.message || 'Extension messaging failed'));
          return;
        }
        if (!response || response.ok !== true) {
          var info = response && response.error ? response.error.info : 'Request failed';
          reject(new Error(String(info)));
          return;
        }
        resolve(response.result);
      });
    });
  }

  function renderOrigins(origins) {
    while (listEl.firstChild) listEl.removeChild(listEl.firstChild);
    emptyEl.style.display = origins.length ? 'none' : '';
    origins.forEach(function (origin) {
      var item = document.createElement('li');
      var label = document.createElement('span');
      label.textContent = origin;
      var revoke = document.createElement('button');
      revoke.type = 'button';
      revoke.className = 'revoke';
      revoke.textContent = 'Revoke';
      revoke.addEventListener('click', function () {
        send({ type: 'REVOKE_ORIGIN', origin: origin })
          .then(function () {
            setStatus('Revoked ' + origin, 'ok');
            return loadSettings();
          })
          .catch(function (err) { setStatus(err.message, 'error'); });
      });
      item.appendChild(label);
      item.appendChild(revoke);
      listEl.appendChild(item);
    });
  }

  function loadSettings() {
    return send({ type: 'GET_SETTINGS' })
      .then(function (settings) {
        originInput.value = settings.applianceOrigin || '';
        localhostInput.checked = Boolean(settings.allowLocalhostDev);
        renderOrigins(settings.approvedOrigins || []);
      })
      .catch(function (err) { setStatus(err.message, 'error'); });
  }

  function requestHostPermission(origin) {
    /* Firefox host match patterns omit ports. Network requests still use
     * the exact configured origin, including a non-default port. */
    var url = new URL(origin);
    var pattern = url.protocol + '//' + url.hostname + '/*';
    return new Promise(function (resolve) {
      if (!chrome.permissions || !chrome.permissions.request) { resolve(true); return; }
      chrome.permissions.request({ origins: [pattern] }, function (granted) { resolve(Boolean(granted)); });
    });
  }

  function isOriginShaped(value, allowLocalhost) {
    try {
      var url = new URL(String(value).trim());
      if (url.username || url.password || url.search || url.hash) return false;
      if (url.pathname !== '/' && url.pathname !== '') return false;
      return url.protocol === 'https:' || (allowLocalhost && url.protocol === 'http:' &&
        (url.hostname === 'localhost' || url.hostname === '127.0.0.1'));
    } catch (e) {
      return false;
    }
  }

  form.addEventListener('submit', function (event) {
    event.preventDefault();
    var origin = originInput.value.trim();
    var allowLocalhost = localhostInput.checked;
    /* Validate synchronously in the user gesture, request the host
     * permission in the same gesture (Chrome/Firefox drop async
     * permission prompts), and persist only after the grant. */
    if (!isOriginShaped(origin, allowLocalhost)) {
      setStatus('Enter an https:// appliance origin (no path or query).', 'error');
      return;
    }
    requestHostPermission(new URL(origin).origin).then(function (granted) {
      if (!granted) {
        setStatus('Host permission was not granted — nothing was saved. Allow access and try again.', 'error');
        return;
      }
      return send({ type: 'SET_APPLIANCE_ORIGIN', applianceOrigin: origin, allowLocalhostDev: allowLocalhost })
        .then(function (result) {
          setStatus('Saved. Appliance: ' + result.applianceOrigin, 'ok');
          originInput.value = result.applianceOrigin;
          return loadSettings();
        })
        .catch(function (err) { setStatus(err.message, 'error'); });
    });
  });

  testButton.addEventListener('click', function () {
    setStatus('Testing…', '');
    send({ type: 'TEST_CONNECTION' })
      .then(function (result) { setStatus('Appliance reachable at ' + result.applianceOrigin, 'ok'); })
      .catch(function (err) { setStatus(err.message, 'error'); });
  });

  loadSettings();
})();
