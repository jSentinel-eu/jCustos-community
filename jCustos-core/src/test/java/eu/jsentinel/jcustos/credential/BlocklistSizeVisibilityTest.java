/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert (contact@sven-ruppert.com)
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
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
package eu.jsentinel.jcustos.credential;

import eu.jsentinel.jcustos.credential.compromised.LocalBlocklistCompromisedPasswordChecker;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * SL042: the number of loaded entries is public, so a health check or the DX bootstrap outside
 * the package can tell 100 000 entries from none. A real file in a {@link TempDir}.
 */
@DisplayName("Password blocklists — size() is readable from another package")
class BlocklistSizeVisibilityTest {

  @TempDir
  Path dir;

  @Test
  @DisplayName("password, Password, a comment and a blank line: one entry")
  void sizeIsPublic() throws IOException {
    Path file = dir.resolve("list.txt");
    Files.writeString(file, "password\nPassword\n# Kommentar\n\n", StandardCharsets.UTF_8);
    assertEquals(1, LocalBlocklistCompromisedPasswordChecker.fromFile(file).size());
  }
}
