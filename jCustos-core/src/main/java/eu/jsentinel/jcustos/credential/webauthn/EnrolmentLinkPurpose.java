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
package eu.jsentinel.jcustos.credential.webauthn;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * Why a one-time enrolment link was issued (Architecture 3.5, 5.8 and 8 of 00.86.00). The link
 * lets its holder register new security keys and nothing else.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public enum EnrolmentLinkPurpose {
  /** An administrator reset the keys of another account (Architecture 5.8); 24 hours by default. */
  ADMIN_RESET,
  /** The host command for the last administrator issued it with the PUK (Architecture 8); 30 minutes by default. */
  EMERGENCY
}
