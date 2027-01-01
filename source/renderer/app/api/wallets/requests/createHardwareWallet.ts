import type { RequestConfig } from '../../common/types';
import type { AdaWallet } from '../types';
import { request } from '../../utils/request';

type WalletInitData = {
  name: string;
  account_public_key: string;
  /** bean-wallet: `ledger` | `trezor`, surfaced as `deviceKind` on CIP-30 approvals. */
  device_kind?: 'ledger' | 'trezor';
};
export const createHardwareWallet = (
  config: RequestConfig,
  {
    walletInitData,
  }: {
    walletInitData: WalletInitData;
  }
): Promise<AdaWallet> => {
  return request(
    {
      method: 'POST',
      path: '/v2/wallets',
      ...config,
    },
    {},
    walletInitData
  );
};
