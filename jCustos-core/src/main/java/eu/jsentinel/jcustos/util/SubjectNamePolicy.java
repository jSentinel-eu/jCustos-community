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
package eu.jsentinel.jcustos.util;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.EnumSet;
import java.util.Objects;
import java.util.Set;

/**
 * Decides whether a user name may be <em>registered</em> (SC060, CWE-1007, CWE-176).
 *
 * <p>{@link SubjectKeyCanonicalizer#defaults()} folds case, compatibility forms and invisible
 * characters, so {@code ALICE}, {@code alice} written with a full-width {@code a} and
 * {@code alice} with a ZERO WIDTH SPACE (U+200B) inside share the key of {@code alice}. It does
 * not fold look-alike letters of other scripts: a CYRILLIC SMALL LETTER A (U+0430) in place of
 * the {@code a} stays a letter of its own, because folding scripts in the key
 * would merge the genuine names of different people. Such a name would be a second account
 * that every list shows as {@code alice}. This policy refuses it where accounts are created -
 * at self-registration, an invitation, an administrator's form - and only there: the login
 * path never applies it, so an existing account always signs in.
 *
 * <p>{@link #defaults()} refuses
 * <ul>
 *   <li>a name that is empty once canonicalised ({@link SubjectNameRejection#EMPTY});</li>
 *   <li>a name with a control, format, private-use or unassigned character, an unpaired
 *       surrogate or any other invisible character anywhere, also inside the name
 *       ({@link SubjectNameRejection#INVALID_CHARACTER}). The invisible characters are exactly
 *       those the canonicaliser removes - every Default_Ignorable_Code_Point of Unicode, also
 *       the ones of the categories {@code Mn} and {@code Lo} such as the variation selectors,
 *       U+034F COMBINING GRAPHEME JOINER and the Hangul fillers - so they are never part of a
 *       stored spelling, whichever canonicaliser the store uses;</li>
 *   <li>a name that mixes scripts beyond the combinations of UTS #39, section 5.2 "Highly
 *       Restrictive" ({@link SubjectNameRejection#MIXED_SCRIPTS}): one script, or Latin with
 *       Han, Hiragana and Katakana, Latin with Han and Bopomofo, or Latin with Han and Hangul.
 *       Characters of the scripts {@code COMMON} and {@code INHERITED} (digits, punctuation,
 *       combining marks) count for no script. {@code alice} with a Cyrillic {@code a} (Latin and
 *       Cyrillic) is refused; {@code alice}, a name written in Cyrillic alone and a Japanese
 *       name with Latin letters (Han and Latin) are accepted.</li>
 * </ul>
 *
 * <p><strong>Limit.</strong> A name written entirely in one script that looks like a name of
 * another - a name of Cyrillic letters only that reads like the Latin {@code ape} - is not
 * detected; that needs the
 * skeleton mapping of {@code confusables.txt} (UTS #39, section 4), which the JDK does not
 * ship.
 *
 * <p>{@link #permissive()} accepts every name: the named opt-out for an application that
 * checks its names itself.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface SubjectNamePolicy {

  /**
   * Checks a user name that is to be registered.
   *
   * @param name the name as the account is to be created with; non-null
   * @return the name unchanged, or why it is refused; never {@code null}
   */
  Result<String, SubjectNameRejection> check(String name);

  /**
   * The policy described in the type comment.
   *
   * @return the shared default policy
   */
  static SubjectNamePolicy defaults() {
    return SubjectNamePolicy::checkDefault;
  }

  /**
   * Accepts every name. For an application that checks the names of new accounts itself; the
   * opt-out of {@link #defaults()}.
   *
   * @return a policy that never refuses
   */
  static SubjectNamePolicy permissive() {
    return name -> Result.success(Objects.requireNonNull(name, "name"));
  }

  private static Result<String, SubjectNameRejection> checkDefault(String name) {
    Objects.requireNonNull(name, "name");
    if (SubjectKeyCanonicalizer.defaults().canonicalize(name).isEmpty()) {
      return Result.failure(SubjectNameRejection.EMPTY);
    }
    Set<Character.UnicodeScript> scripts = EnumSet.noneOf(Character.UnicodeScript.class);
    for (int i = 0; i < name.length();) {
      int codePoint = name.codePointAt(i);
      i += Character.charCount(codePoint);
      if (isInvalid(codePoint)) {
        return Result.failure(SubjectNameRejection.INVALID_CHARACTER);
      }
      Character.UnicodeScript script = Character.UnicodeScript.of(codePoint);
      if (script != Character.UnicodeScript.COMMON && script != Character.UnicodeScript.INHERITED
          && script != Character.UnicodeScript.UNKNOWN) {
        scripts.add(script);
      }
    }
    return highlyRestrictive(scripts)
        ? Result.success(name)
        : Result.failure(SubjectNameRejection.MIXED_SCRIPTS);
  }

  /**
   * Cc, Cf, Co, Cn and the surrogates - an unpaired one is a lone code point of type Cs - and
   * every invisible character the canonicaliser removes: SC060, the Default_Ignorable_Code_Points
   * of the categories Mn and Lo carry the script INHERITED or HANGUL and would otherwise pass.
   */
  private static boolean isInvalid(int codePoint) {
    int type = Character.getType(codePoint);
    return type == Character.CONTROL || type == Character.FORMAT
        || type == Character.PRIVATE_USE || type == Character.UNASSIGNED
        || type == Character.SURROGATE
        || DefaultIgnorables.isDefaultIgnorable(codePoint);
  }

  /** UTS #39, section 5.2: a single script, or one of the three CJK combinations with Latin. */
  private static boolean highlyRestrictive(Set<Character.UnicodeScript> scripts) {
    if (scripts.size() <= 1) {
      return true;
    }
    return within(scripts, Character.UnicodeScript.LATIN, Character.UnicodeScript.HAN,
        Character.UnicodeScript.HIRAGANA, Character.UnicodeScript.KATAKANA)
        || within(scripts, Character.UnicodeScript.LATIN, Character.UnicodeScript.HAN,
        Character.UnicodeScript.BOPOMOFO)
        || within(scripts, Character.UnicodeScript.LATIN, Character.UnicodeScript.HAN,
        Character.UnicodeScript.HANGUL);
  }

  private static boolean within(Set<Character.UnicodeScript> scripts,
                                Character.UnicodeScript first,
                                Character.UnicodeScript... more) {
    return EnumSet.of(first, more).containsAll(scripts);
  }
}
