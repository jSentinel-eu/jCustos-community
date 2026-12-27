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
package eu.jsentinel.jcustos.demo.restclient.backend;

/**
 * Plain username/password for {@link DemoBackendClient#login(Credentials)}.
 * <p>
 * {@link #toString()} masks the password on purpose (SL072, CWE-532, the demo sibling of
 * SA27): the generated form would print it into every log line, exception message or string
 * concatenation that formats the record. Keep the override in a copy of this class.
 */
public record Credentials(String username, String password) {

  /** The user name and a fixed mask instead of the password. */
  @Override
  public String toString() {
    return "Credentials[username=" + username + ", password=***]";
  }
}
