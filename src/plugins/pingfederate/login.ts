/** Copyright © 2024-present P0 Security

This file is part of @p0security/cli

@p0security/cli is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, version 3 of the License.

@p0security/cli is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with @p0security/cli. If not, see <https://www.gnu.org/licenses/>.
**/
import { getProviderDomain, getProviderType } from "../../types/authUtils";
import { AuthorizeResponse, TokenResponse } from "../../types/oidc";
import { OrgData } from "../../types/org";
import { oidcLogin, oidcLoginSteps } from "../oidc/login";

/** Logs in to PingFederate via OIDC
 *
 * The organization's PingFederate OAuth client must allow the Device
 * Authorization grant.
 */
export const pingFederateLogin = async (org: OrgData) =>
  oidcLogin<AuthorizeResponse, TokenResponse>(
    oidcLoginSteps(org, "openid email profile", () => {
      const providerType = getProviderType(org);
      const providerDomain = getProviderDomain(org);

      if (providerType !== "pingfederate" || !providerDomain) {
        throw `Invalid provider ${providerType} (expected pingfederate OIDC provider)`;
      }
      return {
        deviceAuthorizationUrl: `https://${providerDomain}/as/device_authz.oauth2`,
        tokenUrl: `https://${providerDomain}/as/token.oauth2`,
      };
    })
  );
