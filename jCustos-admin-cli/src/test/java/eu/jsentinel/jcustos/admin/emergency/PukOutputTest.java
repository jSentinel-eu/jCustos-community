/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 */
package eu.jsentinel.jcustos.admin.emergency;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyPukFormat;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * S12 (00.86.00): the PUK output after the BootstrapTokenOutput pattern - console banner, or
 * an owner-only file that is created new and whose path alone is printed.
 */
@DisplayName("S12 - PukOutput")
class PukOutputTest {

  @TempDir
  Path directory;

  private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
  private final PrintStream console = new PrintStream(bytes, true, StandardCharsets.UTF_8);
  private final SecretValue value = EmergencyPukFormat.generate(new SecureRandom());
  private final IssuedPuk puk = new IssuedPuk(TenantId.DEFAULT, value, 2,
      EmergencyTestBackend.T0);

  private String plain() {
    return new String(value.asChars());
  }

  @Test
  @DisplayName("the console banner shows the PUK, its generation and the custody instructions")
  void console() {
    assertTrue(new ConsolePukOutput(console).emit(puk).isSuccess());
    String shown = bytes.toString(StandardCharsets.UTF_8);
    assertTrue(shown.contains(plain()));
    assertTrue(shown.contains("generation 2"));
    PukOutput.CUSTODY_INSTRUCTIONS.forEach(line -> assertTrue(shown.contains(line)));
  }

  @Test
  @DisplayName("the file holds the PUK, the console only the path; a second emit is refused")
  void file() throws IOException {
    Path file = directory.resolve("puk.txt");
    FilePukOutput output = new FilePukOutput(file, console);
    assertTrue(output.prepare().isSuccess());
    assertEquals(file.toAbsolutePath().toString(), output.emit(puk).getOrThrow());
    assertTrue(Files.readString(file).contains(plain()));
    assertFalse(bytes.toString(StandardCharsets.UTF_8).contains(plain()));
    assertTrue(output.emit(puk).isFailure(), "the file is never overwritten");
  }

  @Test
  @DisplayName("a symbolic link or a missing directory at the path is refused")
  void refusals() throws IOException {
    Path link = directory.resolve("link.txt");
    try {
      Files.createSymbolicLink(link, directory.resolve("target-does-not-exist.txt"));
    } catch (UnsupportedOperationException | IOException noLinks) {
      assumeTrue(false, "symbolic links are not supported here");
    }
    assertTrue(new FilePukOutput(link, console).prepare().isFailure());
    assertFalse(Files.exists(directory.resolve("target-does-not-exist.txt")));
    assertTrue(new FilePukOutput(directory.resolve("missing/puk.txt"), console).prepare()
        .isFailure());
  }
}
