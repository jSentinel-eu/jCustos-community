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

import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenRecord;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.lang.reflect.GenericArrayType;
import java.lang.reflect.Modifier;
import java.lang.reflect.ParameterizedType;
import java.lang.reflect.RecordComponent;
import java.lang.reflect.Type;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.Deque;
import java.util.Enumeration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * RF14 (exit review 00.86.00): the single-use tables of the Eclipse-Store security store
 * ({@link SingleUsePurposeTable}) hold the {@link SingleUseTokenRecord} records themselves, so
 * the shape of those records - most of them {@code @ExperimentalJCustosApi} types of
 * {@code jCustos-core} - is the stored format. Eclipse Store maps a stored type whose fields
 * changed through its legacy type mapping, heuristically or not at all; open tokens would be lost
 * or refused at the next start, and no other test of this module would notice.
 *
 * <p>This guard pins the stored shape of every single-use record class of {@code jCustos-core}
 * and of this module, and of every jCustos type reachable from its components: the record
 * components in declaration order with their generic types; for an enum, its constants in
 * declaration order and its instance fields, including those of constant bodies (Eclipse Store
 * keeps both in its type dictionary, so a renamed, removed or reordered constant and an added,
 * renamed, removed or retyped enum field change the stored format as well); the permitted
 * subclasses of a sealed type; the instance fields of any other class. JDK types end the walk.
 * Record classes of other modules that an application hands to
 * {@code EclipseStoreJCustosStorage.singleUseTokenStore(Class)} are outside its reach.</p>
 *
 * <p>The record classes are not listed by hand: the test finds every class that implements
 * {@link SingleUseTokenRecord} in {@code jCustos-core} and in this module, directly or through
 * an intermediate interface or superclass, so a new record type fails here until it is pinned
 * as well.</p>
 *
 * <p>When this test fails, the stored format of the single-use tables has changed. Do not only
 * update {@link #PINNED_LAYOUT}: keep the old shape, or give the release a legacy type mapping
 * or a move of the open records and a layout compatibility test written with the previous
 * release (as {@code SingleUseTokenLayoutCompatibilityTest} does for 00.85.00), and update the
 * pin in the same change.</p>
 */
@DisplayName("RF14 — the stored shape of the records in the single-use tables is pinned")
class SingleUseRecordLayoutGuardTest {

  /** Prefix of the types whose shape is pinned; JDK types end the walk. */
  private static final String JCUSTOS_PACKAGE = "eu.jsentinel.";


  /**
   * The stored shape of the single-use tables as of 00.86.00 (00.87.00: the removal epoch of
   * {@code CeremonyRecord}, SC048, read back by {@code CeremonyRecordLayoutCompatibilityTest}),
   * in the form {@link #describe}
   * produces: a line with the type name and its kind, then one indented line per stored field,
   * enum constant, enum field or permitted subclass.
   */
  static final String PINNED_LAYOUT = """
      eu.jsentinel.jcustos.accountlifecycle.EmailVerificationToken record
        purpose: eu.jsentinel.jcustos.credential.token.single.TokenPurpose
        owner: eu.jsentinel.jcustos.credential.token.single.TokenOwner
        lookupKey: java.lang.String
        email: java.lang.String
        issuedAt: java.time.Instant
        expiresAt: java.time.Instant
        state: eu.jsentinel.jcustos.credential.token.single.SingleUseState
        version: long
      eu.jsentinel.jcustos.authentication.totp.EncryptedSecret record
        keyId: java.lang.String
        nonce: byte[]
        ciphertext: byte[]
      eu.jsentinel.jcustos.authentication.totp.TotpAlgorithm enum
        SHA1
        SHA256
        SHA512
        macAlgorithm: java.lang.String
        otpauthName: java.lang.String
        secretLength: int
      eu.jsentinel.jcustos.authentication.totp.TotpCredentialId record
        value: java.lang.String
      eu.jsentinel.jcustos.authentication.totp.service.TotpEnrolmentRecord record
        purpose: eu.jsentinel.jcustos.credential.token.single.TokenPurpose
        owner: eu.jsentinel.jcustos.credential.token.single.TokenOwner
        lookupKey: java.lang.String
        issuedAt: java.time.Instant
        expiresAt: java.time.Instant
        state: eu.jsentinel.jcustos.credential.token.single.SingleUseState
        version: long
        credentialId: eu.jsentinel.jcustos.authentication.totp.TotpCredentialId
        algorithm: eu.jsentinel.jcustos.authentication.totp.TotpAlgorithm
        digits: int
        period: java.time.Duration
        sealed: eu.jsentinel.jcustos.authentication.totp.EncryptedSecret
      eu.jsentinel.jcustos.authorization.api.tenant.TenantId record
        value: java.lang.String
      eu.jsentinel.jcustos.credential.reset.ResetTokenStatus enum
        ISSUED
        CONSUMED
        EXPIRED
        REVOKED
      eu.jsentinel.jcustos.credential.token.single.BasicSingleUseToken record
        purpose: eu.jsentinel.jcustos.credential.token.single.TokenPurpose
        owner: eu.jsentinel.jcustos.credential.token.single.TokenOwner
        lookupKey: java.lang.String
        verifierDigest: byte[]
        issuedAt: java.time.Instant
        expiresAt: java.time.Instant
        state: eu.jsentinel.jcustos.credential.token.single.SingleUseState
        version: long
      eu.jsentinel.jcustos.credential.token.single.SingleUseState enum
        OPEN
        CONSUMED
        RETIRED
        EXPIRED
      eu.jsentinel.jcustos.credential.token.single.TokenOwner record
        tenant: eu.jsentinel.jcustos.authorization.api.tenant.TenantId
        key: java.lang.String
      eu.jsentinel.jcustos.credential.token.single.TokenPurpose record
        name: java.lang.String
      eu.jsentinel.jcustos.credential.webauthn.CeremonyKind enum
        REGISTRATION
        SECOND_FACTOR
        PASSWORDLESS
        STEP_UP
        ENROLMENT
      eu.jsentinel.jcustos.credential.webauthn.CredentialId record
        bytes: byte[]
      eu.jsentinel.jcustos.credential.webauthn.EnrolmentLinkPurpose enum
        ADMIN_RESET
        EMERGENCY
      eu.jsentinel.jcustos.credential.webauthn.UserHandle record
        bytes: byte[]
      eu.jsentinel.jcustos.credential.webauthn.UserVerification enum
        REQUIRED
        PREFERRED
        DISCOURAGED
        webAuthnValue: java.lang.String
      eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass sealed
        permits eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass$AnyAuthenticator
        permits eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass$AttestedHardware
        permits eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass$DeviceBound
      eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass$AnyAuthenticator record
      eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass$AttestedHardware record
        aaguidAllowList: java.util.Set<java.util.UUID>
        consultMetadataService: boolean
      eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass$DeviceBound record
      eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeRecord record
        purpose: eu.jsentinel.jcustos.credential.token.single.TokenPurpose
        owner: eu.jsentinel.jcustos.credential.token.single.TokenOwner
        lookupKey: java.lang.String
        verifierDigest: byte[]
        issuedAt: java.time.Instant
        expiresAt: java.time.Instant
        state: eu.jsentinel.jcustos.credential.token.single.SingleUseState
        version: long
        generation: long
      eu.jsentinel.jcustos.credential.webauthn.store.CeremonyRecord record
        purpose: eu.jsentinel.jcustos.credential.token.single.TokenPurpose
        owner: eu.jsentinel.jcustos.credential.token.single.TokenOwner
        lookupKey: java.lang.String
        issuedAt: java.time.Instant
        expiresAt: java.time.Instant
        state: eu.jsentinel.jcustos.credential.token.single.SingleUseState
        version: long
        kind: eu.jsentinel.jcustos.credential.webauthn.CeremonyKind
        rpId: java.lang.String
        challenge: byte[]
        subject: java.util.Optional<eu.jsentinel.jcustos.logout.SubjectId>
        userHandle: java.util.Optional<eu.jsentinel.jcustos.credential.webauthn.UserHandle>
        userVerification: eu.jsentinel.jcustos.credential.webauthn.UserVerification
        acceptedKeys: java.util.Optional<eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass>
        credentialIds: java.util.Set<eu.jsentinel.jcustos.credential.webauthn.CredentialId>
        removalEpoch: long
      eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkRecord record
        purpose: eu.jsentinel.jcustos.credential.token.single.TokenPurpose
        owner: eu.jsentinel.jcustos.credential.token.single.TokenOwner
        lookupKey: java.lang.String
        verifierDigest: byte[]
        issuedAt: java.time.Instant
        expiresAt: java.time.Instant
        state: eu.jsentinel.jcustos.credential.token.single.SingleUseState
        version: long
        reason: eu.jsentinel.jcustos.credential.webauthn.EnrolmentLinkPurpose
        rpId: java.lang.String
        issuedBy: java.util.Optional<eu.jsentinel.jcustos.logout.SubjectId>
      eu.jsentinel.jcustos.logout.SubjectId record
        value: java.lang.String
      eu.jsentinel.jcustos.persistence.eclipsestore.ResetLink record
        owner: eu.jsentinel.jcustos.credential.token.single.TokenOwner
        lookupKey: java.lang.String
        verifierDigest: byte[]
        issuedAt: java.time.Instant
        expiresAt: java.time.Instant
        status: eu.jsentinel.jcustos.credential.reset.ResetTokenStatus
        state: eu.jsentinel.jcustos.credential.token.single.SingleUseState
        version: long
      """;

  @Test
  @DisplayName("every record type that can be stored in a single-use table has the pinned shape")
  void storedShapeIsPinned() throws Exception {
    List<Class<?>> roots = singleUseRecordTypes();
    assertTrue(roots.contains(ResetLink.class), () -> "the scan sees this module: " + roots);
    assertTrue(roots.size() >= 7, () -> "the scan sees jCustos-core: " + roots);

    assertEquals(PINNED_LAYOUT, describe(roots),
        "The stored format of the single-use tables changed. Keep the shape, or add a legacy"
            + " type mapping or a move of the open records together with a layout compatibility"
            + " test against the previous release, then update PINNED_LAYOUT (see the class"
            + " Javadoc).");
  }

  // ── discovery ──────────────────────────────────────────────────────

  /**
   * @return every concrete class that implements {@link SingleUseTokenRecord}, in
   *     {@code jCustos-core} and in this module, sorted by name
   */
  static List<Class<?>> singleUseRecordTypes() throws IOException, URISyntaxException {
    Map<String, String> classFiles = new TreeMap<>();
    classFiles.putAll(classFiles(codeSourceOf(SingleUseTokenRecord.class)));
    classFiles.putAll(classFiles(codeSourceOf(ResetLink.class)));
    return singleUseRecordTypesIn(classFiles);
  }

  /**
   * Finds the concrete {@link SingleUseTokenRecord} implementations among class files without
   * loading the unrelated ones. A class file is loaded only if it names a marker type; the
   * markers start with {@link SingleUseTokenRecord} and grow by every subtype found, until no
   * new one turns up. A record that names only an intermediate interface or a superclass in its
   * class file - not the record interface itself - is therefore found as well.
   *
   * @param classFiles class files by binary name, each read as ISO-8859-1 text
   * @return the concrete implementations, sorted by name
   */
  static List<Class<?>> singleUseRecordTypesIn(Map<String, String> classFiles) {
    Set<String> markers = new TreeSet<>(Set.of(internalName(SingleUseTokenRecord.class)));
    Set<String> inspected = new TreeSet<>();
    TreeMap<String, Class<?>> found = new TreeMap<>();
    ClassLoader loader = SingleUseRecordLayoutGuardTest.class.getClassLoader();
    boolean markersGrew = true;
    while (markersGrew) {
      markersGrew = false;
      for (Map.Entry<String, String> classFile : classFiles.entrySet()) {
        String name = classFile.getKey();
        if (inspected.contains(name)
            || markers.stream().noneMatch(marker -> classFile.getValue().contains(marker))) {
          continue;
        }
        inspected.add(name);
        Class<?> type = load(name, loader);
        if (type == SingleUseTokenRecord.class
            || !SingleUseTokenRecord.class.isAssignableFrom(type)) {
          continue;
        }
        markersGrew |= markers.add(internalName(type));
        if (!type.isInterface() && !Modifier.isAbstract(type.getModifiers())) {
          found.put(name, type);
        }
      }
    }
    return List.copyOf(found.values());
  }

  private static Class<?> load(String name, ClassLoader loader) {
    try {
      return Class.forName(name, false, loader);
    } catch (ClassNotFoundException e) {
      throw new IllegalStateException("cannot load " + name, e);
    }
  }

  private static String internalName(Class<?> type) {
    return type.getName().replace('.', '/');
  }

  private static Path codeSourceOf(Class<?> type) throws URISyntaxException {
    return Path.of(type.getProtectionDomain().getCodeSource().getLocation().toURI());
  }

  /**
   * The class files of a classes directory or a jar, by binary name, each read as ISO-8859-1
   * text so that a constant-pool entry can be found with {@link String#contains}.
   */
  static Map<String, String> classFiles(Path codeSource) throws IOException {
    Map<String, String> classFiles = new TreeMap<>();
    if (Files.isDirectory(codeSource)) {
      try (Stream<Path> files = Files.walk(codeSource)) {
        for (Path file : files.filter(f -> f.toString().endsWith(".class")).toList()) {
          String relative = codeSource.relativize(file).toString().replace('\\', '/');
          classFiles.put(binaryName(relative), latin1(Files.readAllBytes(file)));
        }
      }
    } else {
      try (JarFile jar = new JarFile(codeSource.toFile())) {
        Enumeration<JarEntry> entries = jar.entries();
        while (entries.hasMoreElements()) {
          JarEntry entry = entries.nextElement();
          if (entry.getName().endsWith(".class") && !entry.getName().startsWith("META-INF/")) {
            try (InputStream in = jar.getInputStream(entry)) {
              classFiles.put(binaryName(entry.getName()), latin1(in.readAllBytes()));
            }
          }
        }
      }
    }
    return classFiles;
  }

  private static String latin1(byte[] classFile) {
    return new String(classFile, StandardCharsets.ISO_8859_1);
  }

  private static String binaryName(String classFilePath) {
    return classFilePath.substring(0, classFilePath.length() - ".class".length())
        .replace('/', '.');
  }

  // ── description ────────────────────────────────────────────────────

  /**
   * Describes the stored shape of the roots and of every jCustos type reachable from their
   * fields, sorted by type name: the type name and its kind, followed by one indented line per
   * stored field of a record or a class, per constant of an enum (in declaration order) and per
   * instance field of an enum (a field of a constant body prefixed with the constant's name), or
   * per permitted subclass of a sealed type. Every line ends with a line feed.
   *
   * @param roots the types the table stores
   * @return the description
   */
  static String describe(List<Class<?>> roots) {
    TreeMap<String, String> blocks = new TreeMap<>();
    Deque<Class<?>> pending = new ArrayDeque<>(roots);
    while (!pending.isEmpty()) {
      Class<?> type = pending.removeFirst();
      if (blocks.containsKey(type.getName())) {
        continue;
      }
      List<Type> reached = new ArrayList<>();
      blocks.put(type.getName(), type.getName() + " " + shapeOf(type, reached));
      for (Type next : reached) {
        collectJCustosTypes(next, pending);
      }
    }
    return String.join("", blocks.values());
  }

  private static String shapeOf(Class<?> type, List<Type> reached) {
    if (type.isEnum()) {
      StringBuilder shape = new StringBuilder("enum\n");
      Enum<?>[] constants = (Enum<?>[]) type.getEnumConstants();
      for (Enum<?> constant : constants) {
        shape.append("  ").append(constant.name()).append("\n");
      }
      appendInstanceFields(type, "", shape, reached);
      for (Enum<?> constant : constants) {
        if (constant.getClass() != type) {
          appendInstanceFields(constant.getClass(), constant.name() + ".", shape, reached);
        }
      }
      return shape.toString();
    }
    if (type.isRecord()) {
      StringBuilder shape = new StringBuilder("record\n");
      for (RecordComponent component : type.getRecordComponents()) {
        reached.add(component.getGenericType());
        shape.append("  ").append(component.getName()).append(": ")
            .append(component.getGenericType().getTypeName()).append("\n");
      }
      return shape.toString();
    }
    if (type.isInterface() || Modifier.isAbstract(type.getModifiers())) {
      Class<?>[] permitted = type.getPermittedSubclasses();
      if (permitted == null) {
        return "open " + (type.isInterface() ? "interface" : "abstract class") + "\n";
      }
      reached.addAll(Arrays.asList(permitted));
      return "sealed\n" + Arrays.stream(permitted).map(Class::getName).sorted()
          .map(name -> "  permits " + name + "\n").collect(Collectors.joining());
    }
    StringBuilder shape = new StringBuilder("class\n");
    for (Class<?> level = type; level != null && level.getName().startsWith(JCUSTOS_PACKAGE);
         level = level.getSuperclass()) {
      appendInstanceFields(level, "", shape, reached);
    }
    return shape.toString();
  }

  /** Appends the stored (non-static, non-transient) fields declared by one class, by name. */
  private static void appendInstanceFields(Class<?> level, String prefix, StringBuilder shape,
                                           List<Type> reached) {
    Arrays.stream(level.getDeclaredFields())
        .filter(field -> !Modifier.isStatic(field.getModifiers())
            && !Modifier.isTransient(field.getModifiers()))
        .sorted(Comparator.comparing(Field::getName))
        .forEach(field -> {
          reached.add(field.getGenericType());
          shape.append("  ").append(prefix).append(field.getName()).append(": ")
              .append(field.getGenericType().getTypeName()).append("\n");
        });
  }

  private static void collectJCustosTypes(Type type, Deque<Class<?>> pending) {
    switch (type) {
      case Class<?> plain when plain.isArray() ->
          collectJCustosTypes(plain.getComponentType(), pending);
      case Class<?> plain -> {
        if (plain.getName().startsWith(JCUSTOS_PACKAGE)) {
          pending.addLast(plain);
        }
      }
      case ParameterizedType parameterized -> {
        collectJCustosTypes(parameterized.getRawType(), pending);
        for (Type argument : parameterized.getActualTypeArguments()) {
          collectJCustosTypes(argument, pending);
        }
      }
      case GenericArrayType array -> collectJCustosTypes(array.getGenericComponentType(), pending);
      default -> {
        // a type variable or wildcard: its bound is pinned where it is declared
      }
    }
  }

  // ── the guard itself ───────────────────────────────────────────────

  /**
   * The description reacts to the changes RF14 is about. Stand-in types of this test play the
   * parts of a stored record and of a jCustos type nested in it.
   */
  @Nested
  @DisplayName("the description changes when the stored shape changes")
  class DescriptionDetectsChanges {

    @Test
    @DisplayName("a renamed or an added component of the record")
    void renamedOrAddedComponent() {
      String pinned = describedAs(Before.class);
      assertNotEquals(pinned, describedAs(Renamed.class));
      assertNotEquals(pinned, describedAs(Added.class));
      assertEquals(pinned, describedAs(Same.class), "an unchanged shape keeps its description");
    }

    @Test
    @DisplayName("a change of a jCustos type nested in a component, and reordered constants")
    void nestedTypeAndEnumOrder() {
      String described = describe(List.of(Before.class));
      assertTrue(described.contains("$Owner record\n  tenant: java.lang.String\n"),
          () -> "the nested owner is described: " + described);
      assertTrue(described.contains("$State enum\n  OPEN\n  CLAIMED\n"),
          () -> "the nested enum is described: " + described);
      assertNotEquals(describedAs(Before.class), describedAs(WithOtherOwner.class),
          "a component added to a nested type changes the description of the root");
      assertNotEquals(describedAs(WithState.class), describedAs(WithReorderedState.class),
          "reordered enum constants change the description");
    }

    @Test
    @DisplayName("an added instance field of an enum, also in a constant body")
    void enumInstanceFields() {
      String fielded = describe(List.of(WithFieldedState.class));
      assertTrue(fielded.contains("$FieldedState enum\n  OPEN\n  CLAIMED\n  rank: int\n"),
          () -> "the enum field is described after the constants: " + fielded);
      assertNotEquals(describedAs(WithState.class), describedAs(WithFieldedState.class),
          "an added enum field changes the description");

      String bodied = describe(List.of(WithBodiedState.class));
      assertTrue(bodied.contains("$BodiedState enum\n  OPEN\n  CLAIMED\n  OPEN.weight: long\n"),
          () -> "the field of a constant body is described: " + bodied);
      assertNotEquals(describedAs(WithState.class), describedAs(WithBodiedState.class),
          "a field added in a constant body changes the description");
    }

    /**
     * The description of a stand-in root under the neutral name {@code X}, with the stand-in
     * enums under the neutral name {@code E}, the types sorted again by their new names.
     */
    private String describedAs(Class<?> root) {
      String prefix = SingleUseRecordLayoutGuardTest.class.getName() + "$";
      String neutral = describe(List.of(root))
          .replace(prefix + root.getSimpleName() + " ", prefix + "X ")
          .replace(prefix + "ReorderedState", prefix + "E")
          .replace(prefix + "FieldedState", prefix + "E")
          .replace(prefix + "BodiedState", prefix + "E")
          .replace(prefix + "OtherOwner", prefix + "Owner")
          .replace(prefix + "State", prefix + "E");
      return Arrays.stream(neutral.split("\n(?=\\S)")).sorted()
          .collect(Collectors.joining("\n"));
    }
  }

  /**
   * The discovery finds a record that reaches {@link SingleUseTokenRecord} only through an
   * intermediate interface.
   */
  @Nested
  @DisplayName("the discovery follows intermediate interfaces")
  class DiscoveryFollowsSubtypes {

    @Test
    @DisplayName("a record that names only an intermediate interface in its class file is found")
    void recordBehindIntermediateInterface() {
      Map<String, String> classFiles = Map.of(
          StandInVerifierRecord.class.getName(),
          "names " + internalName(SingleUseTokenRecord.class),
          StandInViaIntermediate.class.getName(),
          "names " + internalName(StandInVerifierRecord.class),
          Before.class.getName(), "names nothing of interest");
      assertEquals(List.of(StandInViaIntermediate.class), singleUseRecordTypesIn(classFiles));
    }

    @Test
    @DisplayName("the real class files of this test are scanned the same way")
    void realClassFiles() throws Exception {
      List<Class<?>> found =
          singleUseRecordTypesIn(classFiles(codeSourceOf(SingleUseRecordLayoutGuardTest.class)));
      assertTrue(found.contains(StandInViaIntermediate.class), () -> "found: " + found);
      assertTrue(found.stream().noneMatch(Class::isInterface), () -> "found: " + found);
    }
  }

  enum State { OPEN, CLAIMED }

  enum ReorderedState { CLAIMED, OPEN }

  enum FieldedState {
    OPEN, CLAIMED;

    private final int rank = 0;

    int rank() {
      return rank;
    }
  }

  enum BodiedState {
    OPEN {
      private final long weight = 1L;

      @Override
      long weight() {
        return weight;
      }
    },
    CLAIMED;

    long weight() {
      return 0L;
    }
  }

  interface StandInVerifierRecord<R extends StandInVerifierRecord<R>>
      extends SingleUseTokenRecord<R> {
  }

  record StandInViaIntermediate(TokenPurpose purpose, TokenOwner owner, String lookupKey,
                                Instant issuedAt, Instant expiresAt, SingleUseState state,
                                long version)
      implements StandInVerifierRecord<StandInViaIntermediate> {

    @Override
    public StandInViaIntermediate withState(SingleUseState state, long version) {
      return new StandInViaIntermediate(purpose, owner, lookupKey, issuedAt, expiresAt, state,
          version);
    }
  }

  record Owner(String tenant, String key) {
  }

  record Before(Owner owner, String lookupKey, Instant expiresAt, State state) {
  }

  record Same(Owner owner, String lookupKey, Instant expiresAt, State state) {
  }

  record Renamed(Owner owner, String selector, Instant expiresAt, State state) {
  }

  record Added(Owner owner, String lookupKey, Instant expiresAt, State state, long version) {
  }

  record OtherOwner(String tenant, String key, long since) {
  }

  record WithOtherOwner(OtherOwner owner, String lookupKey, Instant expiresAt, State state) {
  }

  record WithState(State state) {
  }

  record WithReorderedState(ReorderedState state) {
  }

  record WithFieldedState(FieldedState state) {
  }

  record WithBodiedState(BodiedState state) {
  }
}
