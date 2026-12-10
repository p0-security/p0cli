/** Copyright © 2024-present P0 Security

This file is part of @p0security/cli

@p0security/cli is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, version 3 of the License.

@p0security/cli is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with @p0security/cli. If not, see <https://www.gnu.org/licenses/>.
**/
import { withRedirectServer } from "../../../common/auth/server";
import { fetchIntegrationConfig } from "../../../drivers/api";
import { Authn } from "../../../types/identity";
import { osSafeOpen } from "../../../util";
import { entraSamlSource } from "../aws";
import { inflateRawSync } from "node:zlib";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../../../common/auth/server", () => ({
  withRedirectServer: vi.fn(),
}));
vi.mock("../../../drivers/api", () => ({
  fetchIntegrationConfig: vi.fn(),
}));
vi.mock("../../../drivers/stdio", () => ({ print2: vi.fn() }));
vi.mock("../../../util", () => ({ osSafeOpen: vi.fn() }));

const TENANT_ID = "00000000-0000-0000-0000-000000000001";
const SAML_APP_ID = "00000000-0000-0000-0000-000000000002";

const authn = {
  identity: { org: { slug: "test-org" } },
  userCredential: { user: { email: "Alice@example.com" } },
} as unknown as Authn;

// Entra ID writes the assertion in the default namespace, without a prefix
const samlFor = (sessionName: string) =>
  Buffer.from(
    `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion"><AttributeStatement><Attribute Name="https://aws.amazon.com/SAML/Attributes/RoleSessionName"><AttributeValue>${sessionName}</AttributeValue></Attribute></AttributeStatement></Assertion></samlp:Response>`
  ).toString("base64");

/** Runs the sign-in, and posts `form` to the local server */
const signIn = async (form: { SAMLResponse?: string }) => {
  vi.mocked(withRedirectServer).mockImplementation(
    async (beginAuth, completeAuth) => {
      await beginAuth({} as any);
      return await completeAuth(undefined, form);
    }
  );
  return await entraSamlSource.fetch(authn, "entra-prod");
};

describe("entraSamlSource", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(fetchIntegrationConfig).mockResolvedValue({
      config: {
        app: {
          "entra-prod": { tenantId: TENANT_ID, samlAppId: SAML_APP_ID },
        },
      },
    });
  });

  it("asks Entra ID for a response at p0cli's URL, on the loopback address only", async () => {
    const saml = samlFor("alice@example.com");

    await expect(signIn({ SAMLResponse: saml })).resolves.toBe(saml);

    const url = new URL(vi.mocked(osSafeOpen).mock.calls[0]![0]);
    expect(url.origin + url.pathname).toBe(
      `https://login.microsoftonline.com/${TENANT_ID}/saml2`
    );
    const request = inflateRawSync(
      Buffer.from(url.searchParams.get("SAMLRequest")!, "base64")
    ).toString();
    expect(request).toContain(
      'AssertionConsumerServiceURL="http://localhost:52702/saml"'
    );
    expect(request).toContain(`<saml:Issuer>${SAML_APP_ID}</saml:Issuer>`);
    const nonce = url.searchParams.get("RelayState")!;
    expect(nonce).toMatch(/^[0-9a-f]{64}$/);
    const options = vi.mocked(withRedirectServer).mock.calls[0]![2]!;
    expect(options).toMatchObject({
      host: "127.0.0.1",
      port: 52702,
      post: "/saml",
    });
    expect(options.accepts!({ RelayState: nonce })).toBe(true);
    expect(options.accepts!({ RelayState: "other" })).toBe(false);
  });

  it("refuses a response for another user", async () => {
    await expect(
      signIn({ SAMLResponse: samlFor("mallory@example.com") })
    ).rejects.toBe(
      "Entra ID signed in mallory@example.com, not Alice@example.com."
    );
  });
});
