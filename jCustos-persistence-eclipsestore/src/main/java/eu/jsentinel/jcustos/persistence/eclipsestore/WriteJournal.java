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
package eu.jsentinel.jcustos.persistence.eclipsestore;

import java.util.function.Supplier;

/**
 * What the running write operation of {@link EclipseStoreJCustosStorage} changed, and how to
 * take it back (JS-SEC-125, SL196).
 *
 * <p>The stored structures - {@link StoredTable}, {@link StoredLog},
 * {@link SingleUsePurposeTable} - and the adapters report every object they change to
 * {@link #changed}; the storage stores those objects in one transaction when the operation
 * ends. Before an object is changed in place, its holder hands {@link #preserve} the means to
 * put it back: should the transaction fail, the storage restores every preserved object of the
 * operation, in the reverse order, so that memory holds the state before the operation again
 * (CWE-460). An object is preserved once per operation - the first snapshot is the state before
 * the operation, later calls for the same object are ignored, and their supplier is not called.
 * Outside a write operation nothing is preserved.</p>
 *
 * <p>Not thread-safe: callers hold the storage's write lock.</p>
 */
interface WriteJournal {

  /**
   * Reports an object the running write operation changed; it is stored when the operation
   * ends.
   *
   * @param object the changed object, as Eclipse Store has to store it
   */
  void changed(Object object);

  /**
   * Preserves the state {@code object} has before the running write operation changes it.
   * Call it before the change.
   *
   * @param object   the object about to change; identity decides whether it was preserved
   * @param snapshot takes the snapshot and returns the action that restores it; called only for
   *                 the first preservation of {@code object} in the operation
   */
  void preserve(Object object, Supplier<Runnable> snapshot);
}
