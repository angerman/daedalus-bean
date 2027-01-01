/**
 * Bundled Trezor Connect core.
 *
 * `@trezor/connect` publishes two entries: `lib/index.js` runs the Connect
 * core in-process (talking to Trezor Bridge / Suite over
 * `http://127.0.0.1:21325`, or WebUSB), while its package `browser` field
 * swaps that for `lib/index-browser.js`, a stub whose every method throws
 * `Method_InvalidPackage`. Webpack (`target: 'web'`) honours the `browser`
 * field, so `webpack.web.config.js` rewrites that one file back to the core
 * entry (see `trezorConnectResolution.js`). Jest resolves `main` and gets
 * the core directly. This module is the single import point so both the
 * bridge and the tests see the same object.
 */

import TrezorConnect from '@trezor/connect';

export default TrezorConnect;
