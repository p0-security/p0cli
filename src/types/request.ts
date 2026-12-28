/** Copyright © 2024-present P0 Security

This file is part of @p0security/cli

@p0security/cli is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, version 3 of the License.

@p0security/cli is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with @p0security/cli. If not, see <https://www.gnu.org/licenses/>.
**/
import { DbPermissionSpec } from "../plugins/db/types";
import { FileTransferPermissionSpec } from "../plugins/file-transfer/types";
import { K8sPermissionSpec } from "../plugins/kubeconfig/types";
import { DelegationField } from "./delegation";
import { AzureRdpRequest } from "./rdp";
import { PluginSshRequest } from "./ssh";

export const DONE_STATUSES = ["DONE", "DONE_NOTIFIED"] as const;
export const DENIED_STATUSES = ["DENIED", "DENIED_NOTIFIED"] as const;
export const ERROR_STATUSES = [
  "ERRORED",
  "ERRORED",
  "ERRORED_NOTIFIED",
] as const;

export type PermissionSpec<
  K extends string,
  P extends Record<string, any>,
  G extends object | undefined = undefined,
  D extends Record<
    string,
    PermissionSpec<any, any, any, any> | undefined
  > = Record<string, never>,
> = {
  type: K;
  permission: P;
  generated: G;
  delegation?: DelegationField<D>;
};

export type PluginRequest =
  | AzureRdpRequest
  | DbPermissionSpec
  | FileTransferPermissionSpec
  | K8sPermissionSpec
  | PluginSshRequest;

export type PermissionRequest<P extends PluginRequest> = P & {
  error?: { message: string };
  status: string;
  principal: string;
};

export type RequestResponse<T> = {
  ok: true;
  message: string;
  id: string;
  request: T;
  isPreexisting: boolean;
  isPersistent: boolean;
  isPreapproved: boolean;
  /** Set when a delegate of the request holds the pre-existing access */
  grantId?: string;
};
