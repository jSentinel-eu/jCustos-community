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
package eu.jsentinel.jcustos.credential.compromised;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * How {@link LocalBlocklistCompromisedPasswordChecker#fromFile(java.nio.file.Path, BlocklistLoadOptions)}
 * and {@link LocalBlocklistCompromisedPasswordChecker#fromLines(java.util.stream.Stream, BlocklistLoadOptions)}
 * read a list (SL042, CWE-636).
 *
 * <ul>
 *   <li>{@link #defaults()}: lines that start with {@code #} are comments, a line that starts
 *       with {@code \#} is an entry that starts with {@code #}, and a list without entries is
 *       refused with {@code blocklist/empty}.</li>
 *   <li>{@link #rawLines()}: no line is a comment and no escape applies - for a leak list taken
 *       over unchanged, which may contain passwords that start with {@code #}. Blank lines are
 *       still skipped.</li>
 *   <li>{@link #allowEmpty()}: a list without entries is loaded; the checker then lists no
 *       password, and {@link CompromisedPasswordScreen} logs
 *       {@code credential/compromised-blocklist-empty} at WARN.</li>
 * </ul>
 *
 * <p>Immutable; every method returns a new instance.</p>
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class BlocklistLoadOptions {

  private static final BlocklistLoadOptions DEFAULTS = new BlocklistLoadOptions(false, false);

  private final boolean emptyAllowed;
  private final boolean raw;

  private BlocklistLoadOptions(boolean emptyAllowed, boolean raw) {
    this.emptyAllowed = emptyAllowed;
    this.raw = raw;
  }

  /**
   * @return comments and the {@code \#} escape recognised, an empty list refused
   */
  public static BlocklistLoadOptions defaults() {
    return DEFAULTS;
  }

  /**
   * @return these options, with a list without entries accepted
   */
  public BlocklistLoadOptions allowEmpty() {
    return new BlocklistLoadOptions(true, raw);
  }

  /**
   * @return these options, with every non-blank line read as an entry
   */
  public BlocklistLoadOptions rawLines() {
    return new BlocklistLoadOptions(emptyAllowed, true);
  }

  /**
   * @return whether a list without entries is accepted
   */
  public boolean isEmptyAllowed() {
    return emptyAllowed;
  }

  /**
   * @return whether every non-blank line is an entry - no comments, no escape
   */
  public boolean isRaw() {
    return raw;
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof BlocklistLoadOptions that
        && emptyAllowed == that.emptyAllowed && raw == that.raw;
  }

  @Override
  public int hashCode() {
    return Boolean.hashCode(emptyAllowed) * 31 + Boolean.hashCode(raw);
  }

  @Override
  public String toString() {
    return "BlocklistLoadOptions[emptyAllowed=" + emptyAllowed + ", raw=" + raw + "]";
  }
}
