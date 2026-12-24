/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.dx.rest.bootstrap;

import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.rest.HttpStatusDecisionMapper;
import eu.jsentinel.jcustos.rest.RestAuthorizationFilter;
import eu.jsentinel.jcustos.rest.RestDecisionContext;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestResponse;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

/**
 * SB86 (CWE-863, CWE-636) on the DX path: a mapper configured with
 * {@code RestSecurity.bootstrap().decisionMapper(...)} that writes the refusal and then returns
 * {@code true} reaches a {@link RestAuthorizationFilter} built without an explicit mapper - and
 * still cannot let a refused request through. Real bootstrap, real filter, real annotation
 * evaluator; no mocks.
 */
@DisplayName("RestSecurity.bootstrap().decisionMapper(...) - a mapper returning true does not admit a refusal (SB86)")
class RestAdmittingDecisionMapperBootstrapTest {

  private final AtomicReference<JCustosSubject> caller = new AtomicReference<>();
  private final AtomicInteger handlerRuns = new AtomicInteger();

  @BeforeEach
  @AfterEach
  void reset() {
    RestDecisionContext.reset();
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("anonymous and USER requests to an ADMIN handler stay refused, an ADMIN request passes")
  void admittingMapper_cannotOpenTheRestriction() throws NoSuchMethodException {
    RestDecisionMapper admitting = (decision, response) -> {
      new HttpStatusDecisionMapper().apply(decision, response);
      return true;
    };
    RestSubjectResolver resolver = request -> Optional.ofNullable(caller.get());
    RestSecurity.bootstrap()
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .subjectResolver(resolver)
        .decisionMapper(admitting)
        .audit(a -> a.logging())
        .logout(new SubjectClearingLogoutService<>(new InMemorySubjectStore(), String.class))
        .install();
    assertSame(admitting, RestDecisionContext.mapper().orElseThrow(),
        "the bootstrap publishes the configured mapper to the filters");

    RestAuthorizationFilter filter = new RestAuthorizationFilter(resolver);

    caller.set(null);
    assertEquals(HttpStatus.UNAUTHORIZED.code(), call(filter));
    caller.set(new JCustosSubject("bob", "Bob", Set.of(new RoleName("USER")), Set.of()));
    assertEquals(HttpStatus.FORBIDDEN.code(), call(filter));
    assertEquals(0, handlerRuns.get(), "the mapper renders the refusal, it does not decide it");

    caller.set(new JCustosSubject("alice", "Alice", Set.of(new RoleName("ADMIN")), Set.of()));
    assertEquals(HttpStatus.NO_CONTENT.code(), call(filter));
    assertEquals(1, handlerRuns.get(), "control: a granted request still runs the handler");
  }

  private int call(RestAuthorizationFilter filter) throws NoSuchMethodException {
    Recording response = new Recording();
    Method deleteAll = AdminHandlers.class.getDeclaredMethod("deleteAll");
    filter.authorizeAndHandle(new Request(), response, (req, res) -> {
      handlerRuns.incrementAndGet();
      res.status(HttpStatus.NO_CONTENT.code());
    }, deleteAll, AdminHandlers.class);
    return response.status;
  }

  @RequiresRole("ADMIN")
  public static final class AdminHandlers {
    public void deleteAll() {
    }
  }

  private record Request() implements RestRequest {
    @Override
    public String method() {
      return "DELETE";
    }

    @Override
    public String path() {
      return "/api/admin/all";
    }

    @Override
    public Map<String, String> headers() {
      return Map.of();
    }

    @Override
    public Map<String, String> queryParameters() {
      return Map.of();
    }
  }

  private static final class Recording implements RestResponse {
    final Map<String, String> headers = new LinkedHashMap<>();
    int status = HttpStatus.OK.code();

    @Override
    public void status(int statusCode) {
      this.status = statusCode;
    }

    @Override
    public void body(String body) {
      // the status is what this test looks at
    }

    @Override
    public void header(String name, String value) {
      headers.put(name, value);
    }
  }
}
