/**
 * Copyright © 2018 Sven Ruppert (contact@sven-ruppert.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.oauth2;

/*-
 * #%L
 * jCustos OAuth2 — RP flows (token endpoint, auth-code, refresh, device)
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 * 
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 * 
 * https://joinup.ec.europa.eu/software/page/eupl
 * 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC176: the FIPS guidance promised TLS 1.3 for every endpoint while the documented recipes built
 * clients that negotiate TLS 1.2. The guidance now names the pinned clients and the recipes use
 * them; {@link MutualTlsProtocolPinningTest} proves the behaviour behind the text.
 */
@DisplayName("SC176 - the FIPS TLS guidance matches what the clients negotiate")
class FipsTlsDocumentationTest {

  private static final String FIPS = "docs/security/credentials/standards/fips-profile.md";
  private static final String MTLS = "docs/security/credentials/standards/mtls-setup.md";
  private static final String OIDC = "docs/dx/5-minute-setup-oidc.md";
  private static final String SKILL = "docs/skills/claude/jcustos-vaadin-oidc-hardening/SKILL.md";

  @Test
  @DisplayName("fips-profile.md no longer claims that the context alone never negotiates down")
  void fipsProfileIsHonest() throws IOException {
    String fips = read(FIPS);

    assertFalse(fips.contains("never negotiates down"), "the SSLContext alone does negotiate down");
    assertTrue(fips.contains("MutualTls.httpClient(mtlsConfig, trustStore)"), "names the pinned mTLS client");
    assertTrue(fips.contains("Tls13HttpClients.newClient()"), "names the pinned plain client");
    assertTrue(fips.contains("The two TLS rows are not enforced by the framework on every path"),
        "the allow-list guarantee is restricted to the JOSE rows");
    assertTrue(fips.contains("- [ ] Every `HttpClient` handed to jCustos"), "operator checklist item");
  }

  @Test
  @DisplayName("the mTLS recipes build the pinned client, not a client from the bare context")
  void recipesUseThePinnedClient() throws IOException {
    for (String doc : new String[] {MTLS, OIDC, SKILL}) {
      String text = read(doc);
      assertTrue(text.contains("MutualTls.httpClient("), doc + " uses MutualTls.httpClient");
      assertFalse(text.contains("HttpClient.newBuilder().sslContext(ctx).build()"),
          doc + " still builds a downgrade-prone client");
    }
    assertFalse(read(OIDC).contains("TLS 1.3 throughout"), "the FIPS section names the clients");
  }

  private static String read(String relative) throws IOException {
    Path dir = Path.of("").toAbsolutePath();
    while (dir != null && !Files.isRegularFile(dir.resolve(FIPS))) {
      dir = dir.getParent();
    }
    if (dir == null) {
      throw new IOException("repository root with " + FIPS + " not found");
    }
    return Files.readString(dir.resolve(relative), StandardCharsets.UTF_8);
  }
}
