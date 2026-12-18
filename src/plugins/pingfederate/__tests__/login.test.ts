/** Copyright © 2024-present P0 Security

This file is part of @p0security/cli

@p0security/cli is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, version 3 of the License.

@p0security/cli is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with @p0security/cli. If not, see <https://www.gnu.org/licenses/>.
**/
import { oidcLoginSteps } from "../../oidc/login";
import { pingFederateLogin } from "../login";
import { describe, expect, it, vi } from "vitest";

vi.mock("../../oidc/login", () => ({
  oidcLogin: vi.fn(),
  oidcLoginSteps: vi.fn(),
}));

const orgWith = (providerType: string) =>
  ({
    auth: {
      type: "sso",
      provider: {
        ssoProvider: "oidc-pkce",
        providerType,
        providerDomain: "sso.example.com",
        providerId: "oidc.pingfederate",
        clientId: "p0-login",
      },
    },
  }) as any;

/** Gets the URLs that the login passes to the OIDC device flow */
const urls = async (providerType: string) => {
  await pingFederateLogin(orgWith(providerType));
  return vi.mocked(oidcLoginSteps).mock.calls.at(-1)![2]();
};

describe("pingFederateLogin", () => {
  it("uses PingFederate's device authorization and token endpoints", async () => {
    await expect(urls("pingfederate")).resolves.toEqual({
      deviceAuthorizationUrl: "https://sso.example.com/as/device_authz.oauth2",
      tokenUrl: "https://sso.example.com/as/token.oauth2",
    });
  });

  it("refuses another provider", async () => {
    await expect(urls("ping")).rejects.toBe(
      "Invalid provider ping (expected pingfederate OIDC provider)"
    );
  });
});
