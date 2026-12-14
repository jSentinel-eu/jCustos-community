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
/**
 * Redemption of the one-time enrolment links (Architecture-WebAuthn 5.8 step 4, open point 10
 * of 00.86.00, work package S6):
 * {@link eu.jsentinel.jcustos.credential.webauthn.enrolment.EnrolmentLinkRedemption} checks a
 * presented link on its own sign-in path, asks for the account's password when it has a usable
 * one ({@link eu.jsentinel.jcustos.credential.webauthn.enrolment.EnrolmentPasswordCheck}),
 * consumes the link once and hands out a
 * {@link eu.jsentinel.jcustos.credential.webauthn.enrolment.RedeemedEnrolment} that admits the
 * registration of new keys and nothing else.
 *
 * @since 00.86.00
 */
package eu.jsentinel.jcustos.credential.webauthn.enrolment;
