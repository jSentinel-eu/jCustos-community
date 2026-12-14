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
 * The emergency access for the last administrator (Architecture-WebAuthn 8 of 00.86.00,
 * decision WebAuthn-7 a, work package S12):
 * {@link eu.jsentinel.jcustos.admin.emergency.EmergencyAccessService} checks the PUK under the
 * attempt counter of the host and issues a single-use enrolment link of 30 minutes for exactly
 * one administrator with a hardware requirement;
 * {@link eu.jsentinel.jcustos.admin.emergency.PukOutput} shows a new PUK exactly once;
 * {@link eu.jsentinel.jcustos.admin.emergency.EmergencyAccessBackend} is what the application
 * supplies. The module has no web adapter and none depends on it: the emergency access is a
 * host command only.
 *
 * @since 00.86.00
 */
package eu.jsentinel.jcustos.admin.emergency;
