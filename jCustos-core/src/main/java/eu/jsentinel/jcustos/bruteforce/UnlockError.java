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
package eu.jsentinel.jcustos.bruteforce;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Objects;

/**
 * Why {@link LoginAttemptAdministration#unlock} or
 * {@link LoginAttemptAdministration#unlockAddress} reset nothing (SB07).
 *
 * <p>Every variant carries a stable machine-readable {@link #code()} and a message that names
 * neither the user name nor the address it was asked about, so it can be shown or logged as it
 * is. An error is never audited; apart from {@link StoreFailed}, nothing was changed either.
 *
 * @since 00.84.30
 */
@ExperimentalJCustosApi
public sealed interface UnlockError
    permits UnlockError.MissingActor, UnlockError.InvalidTarget,
            UnlockError.ForeignTenant, UnlockError.StoreFailed {

  /** @return the stable machine-readable error code (kebab-case) */
  String code();

  /** @return a human-readable message without user names, addresses or secrets */
  String message();

  /** No acting subject was given; an unlock is always attributed to someone. */
  record MissingActor(String message) implements UnlockError {
    /** Validates the component. */
    public MissingActor {
      Objects.requireNonNull(message, "message");
    }

    @Override
    public String code() {
      return "lockout/missing-actor";
    }
  }

  /** The user name or address to unlock was missing or blank. */
  record InvalidTarget(String message) implements UnlockError {
    /** Validates the component. */
    public InvalidTarget {
      Objects.requireNonNull(message, "message");
    }

    @Override
    public String code() {
      return "lockout/invalid-target";
    }
  }

  /** The policy counts for another tenant than the one asked for. */
  record ForeignTenant(String message) implements UnlockError {
    /** Validates the component. */
    public ForeignTenant {
      Objects.requireNonNull(message, "message");
    }

    @Override
    public String code() {
      return "lockout/foreign-tenant";
    }
  }

  /** The {@link LoginAttemptStore} failed; its counters may or may not have been reset. */
  record StoreFailed(String message) implements UnlockError {
    /** Validates the component. */
    public StoreFailed {
      Objects.requireNonNull(message, "message");
    }

    @Override
    public String code() {
      return "lockout/store-failed";
    }
  }
}
