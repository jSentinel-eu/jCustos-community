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

/**
 * SC060 (CWE-176, CWE-1007): the invisible characters that
 * {@link SubjectKeyCanonicalizer#defaults()} removes from a name and that
 * {@link SubjectNamePolicy#defaults()} refuses in a name to be registered. One predicate serves
 * both, so that no character can be removed by the one and slip through the other.
 *
 * <p>The set is Default_Ignorable_Code_Point of Unicode {@code DerivedCoreProperties.txt}, listed
 * explicitly because neither {@code Character.getType} (the variation selectors and U+034F are
 * {@code Mn}, the Hangul fillers {@code Lo}) nor {@code Character.isIdentifierIgnorable} covers
 * it; every further {@code Cf} character is taken as well, so a format character a later Unicode
 * version adds needs no change here.
 */
final class DefaultIgnorables {

  private DefaultIgnorables() {
  }

  /**
   * Whether {@code cp} is an invisible character in the sense of the class comment.
   *
   * @param cp a Unicode code point
   * @return {@code true} for a Default_Ignorable_Code_Point or any other {@code Cf} character
   */
  static boolean isDefaultIgnorable(int cp) {
    return cp == 0x00AD || cp == 0x034F || cp == 0x061C
        || (cp >= 0x115F && cp <= 0x1160)
        || (cp >= 0x17B4 && cp <= 0x17B5)
        || (cp >= 0x180B && cp <= 0x180F)
        || (cp >= 0x200B && cp <= 0x200F)
        || (cp >= 0x202A && cp <= 0x202E)
        || (cp >= 0x2060 && cp <= 0x206F)
        || cp == 0x3164
        || (cp >= 0xFE00 && cp <= 0xFE0F)
        || cp == 0xFEFF || cp == 0xFFA0
        || (cp >= 0xFFF0 && cp <= 0xFFF8)
        || (cp >= 0x1BCA0 && cp <= 0x1BCA3)
        || (cp >= 0x1D173 && cp <= 0x1D17A)
        || (cp >= 0xE0000 && cp <= 0xE0FFF)
        || Character.getType(cp) == Character.FORMAT;
  }
}
