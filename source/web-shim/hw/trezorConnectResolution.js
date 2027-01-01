/**
 * Webpack resolution fix for `@trezor/connect` in the web bundle.
 *
 * The package's `browser` field maps `./lib/index.js` to
 * `./lib/index-browser.js`, a stub that throws `Method_InvalidPackage` from
 * `init` and every method. The Connect core itself (`lib/index.js`) runs in
 * a browser: it speaks to Trezor Bridge / Suite over HTTP or to the device
 * over WebUSB, and only the `browser` mappings for the asset loader and the
 * blockchain workers are wanted. This module is shared by
 * `webpack.web.config.js` (via `NormalModuleReplacementPlugin`) and the
 * unit tests, so the rewrite is exercised without a full webpack build.
 */

/** Matches the resolved stub resource (absolute path, any separator). */
const TREZOR_CONNECT_STUB_PATTERN =
  /[\\/]@trezor[\\/]connect[\\/]lib[\\/]index-browser\.js(\?.*)?$/;

/**
 * @param {unknown} resource resolved module resource
 * @returns {string | null} the core entry path, or null when not the stub
 */
function rewriteTrezorConnectResource(resource) {
  if (typeof resource !== 'string') return null;
  const match =
    /^(.*[\\/]@trezor[\\/]connect[\\/]lib[\\/])index-browser\.js(\?.*)?$/.exec(
      resource
    );
  if (!match) return null;
  return `${match[1]}index.js${match[2] || ''}`;
}

/**
 * `NormalModuleReplacementPlugin` callback: runs on `beforeResolve` (bare
 * request, never matches) and `afterResolve` (resolved resource).
 * @param {{ request?: string, createData?: { resource?: string } }} result
 */
function applyTrezorConnectReplacement(result) {
  const createData = result && result.createData;
  if (!createData || typeof createData.resource !== 'string') return;
  const mapped = rewriteTrezorConnectResource(createData.resource);
  if (mapped) createData.resource = mapped;
}

module.exports = {
  TREZOR_CONNECT_STUB_PATTERN,
  rewriteTrezorConnectResource,
  applyTrezorConnectReplacement,
};
