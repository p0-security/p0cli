/** Copyright © 2024-present P0 Security

This file is part of @p0security/cli

@p0security/cli is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, version 3 of the License.

@p0security/cli is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with @p0security/cli. If not, see <https://www.gnu.org/licenses/>.
**/
import { withRedirectServer } from "../../common/auth/server";
import { samlAttributeValues } from "../../common/saml";
import { fetchIntegrationConfig } from "../../drivers/api";
import { print2 } from "../../drivers/stdio";
import { Authn } from "../../types/identity";
import { osSafeOpen } from "../../util";
import { SamlSource } from "../aws/types";
import { randomBytes } from "node:crypto";
import { deflateRawSync } from "node:zlib";

// The admin adds this URL to the app's reply URLs, and the federation's pool
// roles trust it.
const SAML_HOST = "127.0.0.1";
const SAML_PORT = 52702;
const SAML_PATH = "/saml";
const ACS_URL = `http://localhost:${SAML_PORT}${SAML_PATH}`;

type EntraIdAwsIamFederationConfig = {
  app: Record<string, { tenantId: string; samlAppId: string }>;
};

const ROLE_SESSION_NAME_ATTRIBUTE =
  "https://aws.amazon.com/SAML/Attributes/RoleSessionName";

// Entra accepts the app ID as the Issuer, and returns `RelayState` unchanged
const signInUrl = (tenantId: string, samlAppId: string, nonce: string) => {
  const request = `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_${nonce}" Version="2.0" IssueInstant="${new Date().toISOString()}" AssertionConsumerServiceURL="${ACS_URL}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"><saml:Issuer>${samlAppId.trim()}</saml:Issuer></samlp:AuthnRequest>`;
  const query = new URLSearchParams({
    SAMLRequest: deflateRawSync(request).toString("base64"),
    RelayState: nonce,
  });
  return `https://login.microsoftonline.com/${tenantId.trim()}/saml2?${query.toString()}`;
};

/** Gets the email of the user who is signed in to P0 */
const userEmail = (authn: Authn): string | undefined => {
  const firebaseEmail = authn.userCredential?.user.email;
  if (firebaseEmail) return firebaseEmail;
  const payload = authn.identity.credential.id_token?.split(".")[1];
  return payload
    ? JSON.parse(Buffer.from(payload, "base64url").toString()).email
    : undefined;
};

/** Gets a base64 SAML response for AWS from an Entra ID enterprise application
 *
 * The user signs in to Entra ID in the browser, and Entra ID posts the
 * response to a local server. The server accepts only the response to this
 * sign-in, for the user who is signed in to P0.
 */
const fetchEntraSamlForAws = async (
  authn: Authn,
  appId: string,
  debug?: boolean
) => {
  const { config } = await fetchIntegrationConfig<{
    config: EntraIdAwsIamFederationConfig;
  }>(authn, "entra-id-aws-iam-federation", debug);
  const app = config?.app?.[appId];
  if (!app) throw `Entra ID app ${appId} is not installed.`;
  const email = userEmail(authn);
  if (!email) throw "Can't find your email to check Entra ID's response.";
  const nonce = randomBytes(32).toString("hex");
  const url = signInUrl(app.tenantId, app.samlAppId, nonce);
  return await withRedirectServer<
    void,
    { RelayState?: string; SAMLResponse?: string },
    string
  >(
    async () => {
      try {
        await osSafeOpen(url);
        print2("Sign in to Entra ID in the opened browser window.");
        print2(
          `If no browser opened, visit this URL in a browser on this machine:\n  ${url}`
        );
      } catch {
        print2(`Visit this URL to sign in to Entra ID:\n  ${url}`);
      }
    },
    async (_, { SAMLResponse }) => {
      if (!SAMLResponse) throw "Entra ID sent no SAML response.";
      // P0 sets the session name to the user's email
      const [sessionName] = samlAttributeValues(
        SAMLResponse,
        ROLE_SESSION_NAME_ATTRIBUTE
      );
      if (sessionName?.toLowerCase() !== email.toLowerCase())
        throw `Entra ID signed in ${sessionName ?? "a user without a RoleSessionName"}, not ${email}.`;
      return SAMLResponse;
    },
    {
      accepts: ({ RelayState }) => RelayState === nonce,
      host: SAML_HOST,
      port: SAML_PORT,
      post: SAML_PATH,
    }
  );
};

export const entraSamlSource: SamlSource = {
  fetch: fetchEntraSamlForAws,
  // P0 gives the roles to Entra ID at sign-in
  retries: 0,
};
