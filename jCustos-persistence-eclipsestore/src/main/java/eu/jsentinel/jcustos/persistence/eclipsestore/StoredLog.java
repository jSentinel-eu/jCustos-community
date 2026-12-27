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

import java.util.ArrayList;
import java.util.Iterator;
import java.util.NoSuchElementException;
import java.util.function.Predicate;

/**
 * A persistent append-only sequence whose appends write the last chunk only
 * (JS-SEC-125, CWE-770, CWE-400) — the shape of the audit store, which is
 * appended to, read in order and trimmed at the old end, but never looked up
 * by key.
 *
 * <p>The elements live in chunks of {@value #CHUNK_SIZE}. An append stores
 * the last chunk; every {@value #CHUNK_SIZE}th append also stores the list of
 * chunks. Until 00.84.00 every append rewrote one map over all elements.</p>
 *
 * <p>A stored type: its name and its non-transient field are part of the
 * stored format.</p>
 *
 * <p>Like {@link StoredTable} the log does not write itself: it reports what
 * has to be stored to the {@link WriteJournal} handed to {@link #attach}, and
 * it preserves the list of chunks and every chunk before it changes them, so
 * that a failed write operation can be taken back (SL196). Readers hold the
 * storage's read lock, writers the write lock.</p>
 *
 * @param <E> element type
 */
final class StoredLog<E> {

  /** Elements per chunk; an append writes at most this many references. */
  static final int CHUNK_SIZE = 256;

  private final ArrayList<ArrayList<E>> chunks = new ArrayList<>();

  private transient WriteJournal journal;
  private transient int size;

  StoredLog() {
  }

  /**
   * Builds the working state; called once per opened storage before the log is used.
   *
   * @param journal receives every object that has to be stored and the previous state of
   *                every object about to change
   */
  void attach(WriteJournal journal) {
    this.journal = journal;
    recount();
  }

  /** Counts the elements again: after attaching, and after a failed write was taken back. */
  private void recount() {
    int count = 0;
    for (ArrayList<E> chunk : chunks) {
      count += chunk.size();
    }
    this.size = count;
  }

  /** Preserves a chunk, or the list of chunks, before it changes (SL196). */
  private void preserve(ArrayList<?> list) {
    journal.preserve(list, () -> {
      ArrayList<?> before = new ArrayList<>(list);
      return () -> restore(list, before);
    });
  }

  @SuppressWarnings("unchecked")
  private static <T> void restore(ArrayList<T> list, ArrayList<?> before) {
    list.clear();
    list.addAll((ArrayList<T>) before);
  }

  int size() {
    return size;
  }

  void append(E element) {
    journal.preserve(this, () -> this::recount); // runs after the chunks were restored
    ArrayList<E> last = chunks.isEmpty() ? null : chunks.get(chunks.size() - 1);
    if (last == null || last.size() >= CHUNK_SIZE) {
      preserve(chunks);
      last = new ArrayList<>(CHUNK_SIZE);
      chunks.add(last);
      journal.changed(chunks);
    }
    preserve(last);
    last.add(element);
    journal.changed(last);
    size++;
  }

  /** @return the elements in append order; a live view for the holder of a lock */
  Iterable<E> elements() {
    return () -> new Iterator<>() {
      private int chunk;
      private int position;

      @Override
      public boolean hasNext() {
        while (chunk < chunks.size() && position >= chunks.get(chunk).size()) {
          chunk++;
          position = 0;
        }
        return chunk < chunks.size();
      }

      @Override
      public E next() {
        if (!hasNext()) {
          throw new NoSuchElementException();
        }
        return chunks.get(chunk).get(position++);
      }
    };
  }

  /** @return number of elements removed because {@code filter} accepted them */
  int removeIf(Predicate<E> filter) {
    int removed = 0;
    boolean chunkDropped = false;
    journal.preserve(this, () -> this::recount); // runs after the chunks were restored
    preserve(chunks);
    Iterator<ArrayList<E>> all = chunks.iterator();
    while (all.hasNext()) {
      ArrayList<E> chunk = all.next();
      if (!anyMatches(chunk, filter)) {
        continue;
      }
      preserve(chunk);
      int before = chunk.size();
      chunk.removeIf(filter);
      removed += before - chunk.size();
      if (chunk.isEmpty()) {
        all.remove();
        chunkDropped = true;
      } else {
        journal.changed(chunk);
      }
    }
    if (chunkDropped) {
      journal.changed(chunks);
    }
    size -= removed;
    return removed;
  }

  private static <E> boolean anyMatches(ArrayList<E> chunk, Predicate<E> filter) {
    for (E element : chunk) {
      if (filter.test(element)) {
        return true;
      }
    }
    return false;
  }
}
