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
package eu.jsentinel.jcustos.authentication.assurance;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Set;

/**
 * The authentication method reference values of RFC 8176, section 2 ("Authentication Method
 * Reference Values" registry, initial contents). jCustos writes {@link #PWD}, {@link #OTP},
 * {@link #SWK}, {@link #HWK}, {@link #USER} and {@link #MFA}; the others are recognised when an
 * upstream provider sends them.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class AmrValues {

  /** Biometric authentication using facial recognition. */
  public static final String FACE = "face";
  /** Biometric authentication using a fingerprint. */
  public static final String FPT = "fpt";
  /** Use of geolocation information for authentication. */
  public static final String GEO = "geo";
  /** Proof-of-possession of a hardware-secured key. */
  public static final String HWK = "hwk";
  /** Biometric authentication using an iris scan. */
  public static final String IRIS = "iris";
  /** Knowledge-based authentication. */
  public static final String KBA = "kba";
  /** Multiple-channel authentication. */
  public static final String MCA = "mca";
  /** Multiple-factor authentication. */
  public static final String MFA = "mfa";
  /** One-time password. */
  public static final String OTP = "otp";
  /** Personal identification number or pattern. */
  public static final String PIN = "pin";
  /** Password-based authentication. */
  public static final String PWD = "pwd";
  /** Risk-based authentication. */
  public static final String RBA = "rba";
  /** Biometric authentication using a retina scan. */
  public static final String RETINA = "retina";
  /** Smart card. */
  public static final String SC = "sc";
  /** Confirmation using SMS. */
  public static final String SMS = "sms";
  /** Proof-of-possession of a software-secured key. */
  public static final String SWK = "swk";
  /** Confirmation by telephone call. */
  public static final String TEL = "tel";
  /** User presence test. */
  public static final String USER = "user";
  /** Biometric authentication using a voiceprint. */
  public static final String VBM = "vbm";
  /** Windows integrated authentication. */
  public static final String WIA = "wia";

  /** Values that prove something the subject knows. */
  public static final Set<String> KNOWLEDGE = Set.of(PWD, PIN, KBA);

  /** Values that prove something the subject has. */
  public static final Set<String> POSSESSION = Set.of(HWK, SWK, OTP, SMS, TEL, SC);

  /** Values that prove something the subject is. */
  public static final Set<String> INHERENCE = Set.of(FACE, FPT, IRIS, RETINA, VBM);

  /** Every value of the registry's initial contents. */
  public static final Set<String> REGISTERED = Set.of(FACE, FPT, GEO, HWK, IRIS, KBA, MCA, MFA,
      OTP, PIN, PWD, RBA, RETINA, SC, SMS, SWK, TEL, USER, VBM, WIA);

  private AmrValues() {
  }
}
