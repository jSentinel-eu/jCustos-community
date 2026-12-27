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

import org.eclipse.serializer.afs.types.AFile;
import org.eclipse.store.afs.nio.types.NioFileSystem;
import org.eclipse.store.storage.types.StorageFile;
import org.eclipse.store.storage.types.StorageFileProvider;
import org.eclipse.store.storage.types.StorageFileWriter;
import org.eclipse.store.storage.types.StorageImportSource;
import org.eclipse.store.storage.types.StorageLiveChannelFile;
import org.eclipse.store.storage.types.StorageLiveDataFile;
import org.eclipse.store.storage.types.StorageLiveTransactionsFile;
import org.eclipse.store.storage.types.StorageWriteController;

import java.nio.ByteBuffer;
import java.nio.file.Path;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import static java.util.Objects.requireNonNull;

/**
 * SL201 (CWE-276, CWE-732): a {@link StorageFileWriter} that makes every storage file owner-only
 * before the first byte is written into it. Eclipse Store creates its data and transaction files
 * with the process umask - under {@code 022} readable for everyone - and switches to a new data
 * file at about 8 MB, during housekeeping as well. Restricting the files once after the start
 * left every file created afterwards open until the next start.
 *
 * <p>Every write Eclipse Store makes into a channel file goes through this writer: the store of a
 * commit, the entries of the transaction log, the transfer of live data into a new file during
 * housekeeping and an import. Before the first of them reaches a file, the file is restricted to
 * its owner ({@link StorageTreeHardening#restrictStorageFile}); a file that does not exist yet is
 * created owner-only. A file that cannot be restricted is not written: the write fails, and
 * Eclipse Store stops the channel instead of writing security state into a file that group or
 * others may read. Each file is restricted once; a deleted file is forgotten.</p>
 *
 * <p>Writes into a file that is not on the default NIO filesystem pass unchanged; the storage
 * directory of such a store is reported by {@link StorageTreeHardening} (SL202).</p>
 *
 * @since 00.87.00
 */
final class OwnerOnlyStorageFileWriter implements StorageFileWriter {

  private final StorageFileWriter delegate;
  private final String logPrefix;
  /** Identifiers of the files restricted so far; shared by the writers of all channels. */
  private final Set<String> restricted;

  private OwnerOnlyStorageFileWriter(StorageFileWriter delegate, String logPrefix,
                                     Set<String> restricted) {
    this.delegate = requireNonNull(delegate, "delegate");
    this.logPrefix = requireNonNull(logPrefix, "logPrefix");
    this.restricted = restricted;
  }

  /**
   * @param original  the provider Eclipse Store would have used; its writers do the writing
   * @param logPrefix stable code that starts the message of a refused write
   * @return a provider whose writers restrict each file before they write into it
   */
  static StorageFileWriter.Provider provider(StorageFileWriter.Provider original,
                                             String logPrefix) {
    requireNonNull(original, "original");
    requireNonNull(logPrefix, "logPrefix");
    Set<String> restricted = ConcurrentHashMap.newKeySet();
    return new StorageFileWriter.Provider() {
      @Override
      public StorageFileWriter provideWriter() {
        return new OwnerOnlyStorageFileWriter(original.provideWriter(), logPrefix, restricted);
      }

      @Override
      public StorageFileWriter provideWriter(int channelIndex) {
        return new OwnerOnlyStorageFileWriter(original.provideWriter(channelIndex), logPrefix,
            restricted);
      }
    };
  }

  @Override
  public long write(StorageFile file, Iterable<? extends ByteBuffer> buffers) {
    restrict(file);
    return delegate.write(file, buffers);
  }

  @Override
  public long writeStore(StorageLiveDataFile targetFile,
                         Iterable<? extends ByteBuffer> byteBuffers) {
    restrict(targetFile);
    return delegate.writeStore(targetFile, byteBuffers);
  }

  @Override
  public long writeImport(StorageImportSource source, long sourceOffset, long copyLength,
                          StorageLiveDataFile targetFile) {
    restrict(targetFile);
    return delegate.writeImport(source, sourceOffset, copyLength, targetFile);
  }

  @Override
  public long writeTransfer(StorageLiveDataFile sourceFile, long sourceOffset, long copyLength,
                            StorageLiveDataFile targetFile) {
    restrict(targetFile);
    return delegate.writeTransfer(sourceFile, sourceOffset, copyLength, targetFile);
  }

  @Override
  public long writeTransactionEntryCreate(StorageLiveTransactionsFile transactionFile,
                                          Iterable<? extends ByteBuffer> byteBuffers,
                                          StorageLiveDataFile dataFile) {
    restrict(transactionFile);
    return delegate.writeTransactionEntryCreate(transactionFile, byteBuffers, dataFile);
  }

  @Override
  public long writeTransactionEntryStore(StorageLiveTransactionsFile transactionFile,
                                         Iterable<? extends ByteBuffer> byteBuffers,
                                         StorageLiveDataFile dataFile, long dataFileOffset,
                                         long storeLength) {
    restrict(transactionFile);
    return delegate.writeTransactionEntryStore(transactionFile, byteBuffers, dataFile,
        dataFileOffset, storeLength);
  }

  @Override
  public long writeTransactionEntryTransfer(StorageLiveTransactionsFile transactionFile,
                                            Iterable<? extends ByteBuffer> byteBuffers,
                                            StorageLiveDataFile dataFile, long dataFileOffset,
                                            long storeLength) {
    restrict(transactionFile);
    return delegate.writeTransactionEntryTransfer(transactionFile, byteBuffers, dataFile,
        dataFileOffset, storeLength);
  }

  @Override
  public long writeTransactionEntryDelete(StorageLiveTransactionsFile transactionFile,
                                          Iterable<? extends ByteBuffer> byteBuffers,
                                          StorageLiveDataFile dataFile) {
    restrict(transactionFile);
    return delegate.writeTransactionEntryDelete(transactionFile, byteBuffers, dataFile);
  }

  @Override
  public long writeTransactionEntryTruncate(StorageLiveTransactionsFile transactionFile,
                                            Iterable<? extends ByteBuffer> byteBuffers,
                                            StorageLiveDataFile dataFile, long newFileLength) {
    restrict(transactionFile);
    return delegate.writeTransactionEntryTruncate(transactionFile, byteBuffers, dataFile,
        newFileLength);
  }

  @Override
  public void truncate(StorageLiveChannelFile<?> file, long newLength,
                       StorageFileProvider fileProvider) {
    delegate.truncate(file, newLength, fileProvider);
  }

  @Override
  public void delete(StorageLiveDataFile file, StorageWriteController writeController,
                     StorageFileProvider fileProvider) {
    restricted.remove(file.identifier());
    delegate.delete(file, writeController, fileProvider);
  }

  /**
   * Restricts {@code file} to its owner unless that was done before.
   *
   * @throws IllegalStateException when the file cannot be restricted; nothing is written then
   */
  private void restrict(StorageFile file) {
    String identifier = file.identifier();
    if (restricted.contains(identifier)) {
      return;
    }
    AFile handle = file.file();
    if (!(handle.fileSystem() instanceof NioFileSystem nio)) {
      return;
    }
    Path path = nio.resolve(handle);
    StorageTreeHardening.restrictStorageFile(path, logPrefix);
    restricted.add(identifier);
  }
}
