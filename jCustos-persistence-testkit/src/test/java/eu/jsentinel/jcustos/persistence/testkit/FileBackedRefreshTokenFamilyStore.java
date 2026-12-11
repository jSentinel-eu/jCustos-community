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
package eu.jsentinel.jcustos.persistence.testkit;

import eu.jsentinel.jcustos.oauth2.api.RefreshTokenFamilyStore;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * A small durable {@link RefreshTokenFamilyStore} for the contract (SB90): one line per
 * family in a text file, rewritten atomically on every change. A line holds the family
 * id (base64url), its status ({@code LIVE} or {@code REVOKED}), whether its history is
 * complete, the current hash and the hashes it rotated away. A revocation is a durable
 * status, not a deletion, and a family the store never recorded is refused and recorded
 * as revoked, never created. Reopening the file is a real restart: nothing but the file
 * carries over.
 *
 * <p>It is the reference binding that makes the restart path of
 * {@link RefreshTokenFamilyStoreContract} run at least once in this repository, not a
 * store for production: every change rewrites the whole file.</p>
 */
final class FileBackedRefreshTokenFamilyStore implements RefreshTokenFamilyStore {

  private static final String LIVE = "LIVE";
  private static final String REVOKED = "REVOKED";
  private static final String NONE = "-";
  private static final String FIELD = "\t";
  private static final String HASHES = ",";

  private final Path file;
  private final Map<String, Family> families = new LinkedHashMap<>();
  private boolean closed;

  /**
   * Opens the store over {@code file}; a missing file is an empty store.
   *
   * @param file the file that holds the families
   */
  FileBackedRefreshTokenFamilyStore(Path file) {
    this.file = Objects.requireNonNull(file, "file");
    load();
  }

  /** @return the file this store reads and writes */
  Path file() {
    return file;
  }

  /** Closes the store; every later call fails, so a test cannot read a stale instance. */
  synchronized void close() {
    closed = true;
  }

  @Override
  public synchronized void recordIssued(String familyId, String tokenHash) {
    Objects.requireNonNull(familyId, "familyId");
    Objects.requireNonNull(tokenHash, "tokenHash");
    requireOpen();
    families.put(familyId, Family.live(tokenHash));
    save();
  }

  @Override
  public synchronized RotationResult consumeAndRotate(String familyId, String presentedHash,
                                                      String newHash) {
    Objects.requireNonNull(newHash, "newHash");
    if (detectReuse(familyId, presentedHash) == RotationResult.REUSE_DETECTED) {
      return RotationResult.REUSE_DETECTED;
    }
    families.get(familyId).rotateTo(newHash);
    save();
    return RotationResult.ROTATED;
  }

  @Override
  public synchronized RotationResult detectReuse(String familyId, String presentedHash) {
    Objects.requireNonNull(familyId, "familyId");
    Objects.requireNonNull(presentedHash, "presentedHash");
    requireOpen();
    Family family = families.get(familyId);
    if (family != null && !family.revoked && presentedHash.equals(family.current)) {
      return RotationResult.ROTATED;
    }
    revokeFamily(familyId);
    return RotationResult.REUSE_DETECTED;
  }

  @Override
  public synchronized void revokeFamily(String familyId) {
    Objects.requireNonNull(familyId, "familyId");
    requireOpen();
    families.put(familyId, Family.revokedFamily());
    save();
  }

  @Override
  public synchronized PresentedHash classify(String familyId, String presentedHash) {
    Objects.requireNonNull(familyId, "familyId");
    Objects.requireNonNull(presentedHash, "presentedHash");
    requireOpen();
    Family family = families.get(familyId);
    if (family == null || family.revoked) {
      return PresentedHash.UNKNOWN;
    }
    if (presentedHash.equals(family.current)) {
      return PresentedHash.CURRENT;
    }
    if (family.earlier.contains(presentedHash)) {
      return PresentedHash.PREVIOUSLY_ISSUED;
    }
    return family.complete ? PresentedHash.UNKNOWN : PresentedHash.UNDETERMINED;
  }

  private void requireOpen() {
    if (closed) {
      throw new IllegalStateException("store over " + file + " is closed");
    }
  }

  private void load() {
    if (!Files.exists(file)) {
      return;
    }
    try {
      for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
        if (line.isBlank()) {
          continue;
        }
        String[] fields = line.split(FIELD, -1);
        String familyId = new String(Base64.getUrlDecoder().decode(fields[0]), StandardCharsets.UTF_8);
        families.put(familyId, Family.parse(fields));
      }
    } catch (IOException e) {
      throw new UncheckedIOException("cannot read " + file, e);
    }
  }

  private void save() {
    StringBuilder text = new StringBuilder();
    families.forEach((familyId, family) -> text
        .append(Base64.getUrlEncoder().withoutPadding()
            .encodeToString(familyId.getBytes(StandardCharsets.UTF_8)))
        .append(FIELD).append(family.format()).append('\n'));
    try {
      Path next = file.resolveSibling(file.getFileName() + ".next");
      Files.writeString(next, text, StandardCharsets.UTF_8);
      Files.move(next, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    } catch (IOException e) {
      throw new UncheckedIOException("cannot write " + file, e);
    }
  }

  /** One line of the file. */
  private static final class Family {
    private final boolean revoked;
    private final List<String> earlier = new ArrayList<>();
    private String current;
    private boolean complete = true;

    private Family(boolean revoked, String current) {
      this.revoked = revoked;
      this.current = current;
    }

    static Family live(String current) {
      return new Family(false, current);
    }

    static Family revokedFamily() {
      return new Family(true, null);
    }

    static Family parse(String[] fields) {
      boolean revoked = REVOKED.equals(fields[1]);
      Family family = new Family(revoked, NONE.equals(fields[3]) ? null : fields[3]);
      family.complete = Boolean.parseBoolean(fields[2]);
      if (!NONE.equals(fields[4])) {
        family.earlier.addAll(List.of(fields[4].split(HASHES)));
      }
      return family;
    }

    void rotateTo(String newHash) {
      if (newHash.equals(current)) {
        return;
      }
      earlier.add(current);
      if (earlier.size() > ISSUED_HASH_HISTORY - 1) {
        earlier.removeFirst();
        complete = false;
      }
      current = newHash;
    }

    String format() {
      return String.join(FIELD, revoked ? REVOKED : LIVE, Boolean.toString(complete),
          current == null ? NONE : current,
          earlier.isEmpty() ? NONE : String.join(HASHES, earlier));
    }
  }
}
