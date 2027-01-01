const path = require('path');
const webpack = require('webpack');
const HtmlWebpackPlugin = require('html-webpack-plugin');

const baseConfig = require('./webpack.config');
const {
  TREZOR_CONNECT_STUB_PATTERN,
  applyTrezorConnectReplacement,
} = require('../web-shim/hw/trezorConnectResolution');

const isDevelopment = process.env.NODE_ENV === 'development';

const basePlugins = (baseConfig.plugins || []).filter(
  (plugin) => plugin.constructor && plugin.constructor.name !== 'HtmlWebpackPlugin'
);

module.exports = {
  ...baseConfig,
  entry: ['./source/web-shim/bootstrap.ts'],
  output: {
    path: path.join(process.cwd(), 'dist/web'),
    publicPath: '/',
    assetModuleFilename: 'assets/[hash][ext][query]',
  },
  mode: isDevelopment ? 'development' : 'production',
  target: 'web',
  devtool: isDevelopment ? 'eval-source-map' : 'source-map',
  optimization: {
    minimize: false,
  },
  module: baseConfig.module,
  resolve: {
    ...baseConfig.resolve,
    alias: {
      ...baseConfig.resolve.alias,
      // ProvidePlugin also injects this path into fully specified ESM imports.
      'process/browser$': require.resolve('process/browser.js'),
      [path.join(__dirname, 'app/api/utils/request')]: path.join(
        __dirname,
        '../web-shim/http/fetchRequest.ts'
      ),
      [path.join(__dirname, 'app/api/utils/request.ts')]: path.join(
        __dirname,
        '../web-shim/http/fetchRequest.ts'
      ),
      [path.join(__dirname, 'app/ipc/lib/RendererIpcChannel')]: path.join(
        __dirname,
        '../web-shim/ipc/WebIpcChannel.ts'
      ),
      [path.join(__dirname, 'app/ipc/lib/RendererIpcChannel.ts')]: path.join(
        __dirname,
        '../web-shim/ipc/WebIpcChannel.ts'
      ),
      [path.join(__dirname, 'app/ipc/lib/RendererIpcConversation')]: path.join(
        __dirname,
        '../web-shim/ipc/WebIpcConversation.ts'
      ),
      [path.join(__dirname, 'app/ipc/lib/RendererIpcConversation.ts')]: path.join(
        __dirname,
        '../web-shim/ipc/WebIpcConversation.ts'
      ),
      electron: path.join(__dirname, '../web-shim/electron-mock.ts'),
      'electron-log-daedalus': path.join(
        __dirname,
        '../web-shim/logger-shim.ts'
      ),
      '@ledgerhq/hw-transport-node-hid': path.join(
        __dirname,
        '../web-shim/hw/WebHardwareWalletBridge.ts'
      ),
    },
    fallback: {
      ...baseConfig.resolve.fallback,
      events: require.resolve('events'),
      util: require.resolve('util'),
      fs: false,
      net: false,
      tls: false,
      child_process: false,
      usb: false,
      'node-hid': false,
    },
  },
  experiments: {
    syncWebAssembly: true,
  },
  plugins: [
    ...basePlugins,
    // @trezor/connect's `browser` field swaps its core entry for a stub that
    // throws Method_InvalidPackage; bundle the core instead (the stub is the
    // only file rewritten, so the asset/worker browser mappings stay).
    new webpack.NormalModuleReplacementPlugin(
      TREZOR_CONNECT_STUB_PATTERN,
      applyTrezorConnectReplacement
    ),
    new HtmlWebpackPlugin({
      template: 'source/web-shim/index.html',
      inject: 'body',
      scriptLoading: 'blocking',
    }),
  ],
};
