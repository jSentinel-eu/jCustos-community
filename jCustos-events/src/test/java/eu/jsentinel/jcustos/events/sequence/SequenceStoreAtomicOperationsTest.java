package eu.jsentinel.jcustos.events.sequence;

/*-
 * #%L
 * jCustos Events — Security Event Bus core
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.events.api.EventProducerId;
import eu.jsentinel.jcustos.events.api.EventSequence;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.lang.classfile.ClassFile;
import java.lang.constant.ClassDesc;
import java.lang.constant.ConstantDescs;
import java.lang.constant.MethodTypeDesc;
import java.lang.invoke.MethodHandles;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER60 (CWE-362): {@link JCustosEventSequenceStore#reserveNext},
 * {@link JCustosEventSequenceStore#compareAndAdvance} and
 * {@link JCustosEventSequenceStore#releaseReservation} used to be {@code default} methods that
 * composed {@code lastSequence} and {@code updateSequence} - a read-then-write that reopens the
 * lost-update race R011, R016 and JS-SEC-108 closed. A third-party store that implemented only
 * the two primitives compiled and inherited that race. Since 00.87.00 the three methods are
 * abstract: such a store no longer compiles, and a store compiled against an older version fails
 * with {@link AbstractMethodError} instead of reserving or advancing non-atomically.
 * <p>
 * The store "compiled against an older version" is generated here with the class-file API: a
 * real class that implements {@link JCustosEventSequenceStore} with {@code lastSequence} and
 * {@code updateSequence} only, exactly the bytecode such a store has.
 */
@DisplayName("JCustosEventSequenceStore — the atomic operations have no default (ER60)")
class SequenceStoreAtomicOperationsTest {

  private static final String RESERVE_NEXT = "reserveNext";
  private static final String COMPARE_AND_ADVANCE = "compareAndAdvance";
  private static final String RELEASE_RESERVATION = "releaseReservation";
  private static final EventProducerId PRODUCER = EventProducerId.of("legacy-producer");

  @ParameterizedTest(name = "{0} is abstract")
  @ValueSource(strings = {RESERVE_NEXT, COMPARE_AND_ADVANCE, RELEASE_RESERVATION})
  @DisplayName("the atomic operations are abstract, not default methods")
  void atomicOperation_isAbstract(String name) {
    Method method = declared(name);

    assertFalse(method.isDefault(),
        name + " must not inherit a non-atomic read-then-write from the interface");
    assertTrue(Modifier.isAbstract(method.getModifiers()), name + " must be abstract");
  }

  @Test
  @DisplayName("resetSequence keeps its default: a single updateSequence write needs no atomic step")
  void resetSequence_staysDefault() {
    assertTrue(declared("resetSequence").isDefault());
  }

  @Test
  @DisplayName("a store compiled without reserveNext fails instead of reserving non-atomically")
  void legacyStore_reserveNext_failsClosed() throws ReflectiveOperationException {
    JCustosEventSequenceStore legacy = LegacyStore.create();

    assertThrows(AbstractMethodError.class,
        () -> legacy.reserveNext(TenantId.DEFAULT, PRODUCER));
  }

  @Test
  @DisplayName("a store compiled without compareAndAdvance fails instead of advancing non-atomically")
  void legacyStore_compareAndAdvance_failsClosed() throws ReflectiveOperationException {
    JCustosEventSequenceStore legacy = LegacyStore.create();

    assertThrows(AbstractMethodError.class, () -> legacy.compareAndAdvance(TenantId.DEFAULT,
        PRODUCER, Optional.empty(), EventSequence.FIRST));
  }

  @Test
  @DisplayName("a store compiled without releaseReservation fails instead of handing back non-atomically")
  void legacyStore_releaseReservation_failsClosed() throws ReflectiveOperationException {
    JCustosEventSequenceStore legacy = LegacyStore.create();

    assertThrows(AbstractMethodError.class,
        () -> legacy.releaseReservation(TenantId.DEFAULT, PRODUCER, EventSequence.FIRST));
  }

  @Test
  @DisplayName("the primitives of a store compiled against an older version keep working")
  void legacyStore_primitives_stillWork() throws ReflectiveOperationException {
    JCustosEventSequenceStore legacy = LegacyStore.create();

    legacy.updateSequence(TenantId.DEFAULT, PRODUCER, EventSequence.FIRST);
    assertEquals(Optional.empty(), legacy.lastSequence(TenantId.DEFAULT, PRODUCER));
  }

  private static Method declared(String name) {
    Method[] matches = Arrays.stream(JCustosEventSequenceStore.class.getDeclaredMethods())
        .filter(method -> method.getName().equals(name))
        .toArray(Method[]::new);
    assertEquals(1, matches.length, "exactly one declaration of " + name);
    return matches[0];
  }

  /**
   * The bytecode of a store compiled against 00.86.00 or earlier: it implements
   * {@link JCustosEventSequenceStore} with {@code lastSequence} (always empty) and
   * {@code updateSequence} (ignores the write) only and relied on the former defaults.
   */
  private static final class LegacyStore {

    private static final ClassDesc SELF = ClassDesc.of(
        JCustosEventSequenceStore.class.getPackageName() + ".LegacyReadWriteSequenceStore");
    private static final ClassDesc TENANT = ClassDesc.of(TenantId.class.getName());
    private static final ClassDesc PRODUCER_ID = ClassDesc.of(EventProducerId.class.getName());
    private static final ClassDesc SEQUENCE = ClassDesc.of(EventSequence.class.getName());
    private static final ClassDesc OPTIONAL = ClassDesc.of(Optional.class.getName());
    private static final Class<?> TYPE = define();

    private LegacyStore() {
    }

    static JCustosEventSequenceStore create() throws ReflectiveOperationException {
      return (JCustosEventSequenceStore) TYPE.getConstructor().newInstance();
    }

    private static Class<?> define() {
      byte[] bytes = ClassFile.of().build(SELF, type -> type
          .withFlags(ClassFile.ACC_PUBLIC | ClassFile.ACC_FINAL)
          .withInterfaceSymbols(ClassDesc.of(JCustosEventSequenceStore.class.getName()))
          .withMethodBody(ConstantDescs.INIT_NAME, ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC,
              code -> code.aload(0)
                  .invokespecial(ConstantDescs.CD_Object, ConstantDescs.INIT_NAME,
                      ConstantDescs.MTD_void)
                  .return_())
          .withMethodBody("lastSequence", MethodTypeDesc.of(OPTIONAL, TENANT, PRODUCER_ID),
              ClassFile.ACC_PUBLIC,
              code -> code.invokestatic(OPTIONAL, "empty", MethodTypeDesc.of(OPTIONAL))
                  .areturn())
          .withMethodBody("updateSequence",
              MethodTypeDesc.of(ConstantDescs.CD_void, TENANT, PRODUCER_ID, SEQUENCE),
              ClassFile.ACC_PUBLIC, code -> code.return_()));
      try {
        return MethodHandles.lookup().defineClass(bytes);
      } catch (IllegalAccessException e) {
        throw new IllegalStateException("cannot define the legacy sequence store", e);
      }
    }
  }
}
