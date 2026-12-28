/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.credential.propagation;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * Marks a {@link TokenCredentialStore} that holds one credential for the whole process. Every
 * caller and every user sees the last bound credential, and any {@link #clear()} empties it for
 * everyone; such a store is never suitable for an application with more than one concurrent
 * user (SC042, CWE-488, CWE-668).
 *
 * <p>The DX bootstrap reports a store with this marker as {@code propagation/store-process-wide}
 * - an ERROR in {@code STRICT}, where the store is not installed and the start is refused, a
 * WARNING in {@code PRODUCTION} and without {@code .mode(...)}, INFO in {@code DEVELOPMENT} - and
 * {@code PropagationDiagnosticContributor} reports the same code. A store of a third party that
 * keeps one slot for the process carries the marker as well, so the check does not depend on
 * one class name.</p>
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public interface ProcessWideTokenCredentialStore extends TokenCredentialStore {
}
