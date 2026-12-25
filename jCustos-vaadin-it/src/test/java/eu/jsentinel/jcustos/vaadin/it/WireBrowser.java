/**
 * Copyright © 2026 Sven Ruppert (contact@sven-ruppert.com)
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
package eu.jsentinel.jcustos.vaadin.it;

import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import com.vaadin.flow.internal.nodefeature.ElementPropertyMap;
import com.vaadin.flow.internal.nodefeature.NodeFeatureRegistry;
import com.vaadin.flow.shared.ApplicationConstants;
import com.vaadin.flow.shared.JsonConstants;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.WebSocket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Predicate;

/**
 * One browser, reduced to what the Vaadin client engine sends: {@code v-r=init}, UIDL
 * requests and the Atmosphere WebSocket of push - over {@link HttpClient} and
 * {@link WebSocket} of the JDK, with the session cookie the browser holds. No client engine
 * runs; the messages are the ones the engine would send, and the node ids come from the UIDL
 * changes the server sent, as in the browser.
 */
final class WireBrowser {

  static final String SESSION_COOKIE = "JSESSIONID";
  static final Duration TIMEOUT = Duration.ofSeconds(20);

  private static final String UIDL_PREFIX = "for(;;);";
  private static final String COOKIE_HEADER = "Cookie";
  private static final String SET_COOKIE_HEADER = "Set-Cookie";
  private static final String CONTENT_TYPE_HEADER = "Content-Type";
  private static final ObjectMapper JSON = JsonMapper.builder().build();

  private final HttpClient http;
  private final URI base;
  private volatile String sessionId;

  /**
   * @param sessionId the value of the session cookie the browser holds from the start - a
   *                  planted id - or {@code null}
   */
  WireBrowser(HttpClient http, URI base, String sessionId) {
    this.http = http;
    this.base = base;
    this.sessionId = sessionId;
  }

  /** The value of the session cookie the browser holds now, or {@code null}. */
  String sessionId() {
    return sessionId;
  }

  // ── requests ──────────────────────────────────────────────────────

  /** A response, with the session cookie it set, if any. */
  record Response(int status, String body, Optional<String> setSessionId) {

    /** The UIDL message of a UIDL or push answer, without the {@code for(;;);} guard. */
    ObjectNode uidl() {
      return WireBrowser.uidl(body);
    }

    boolean sessionExpired() {
      return WireBrowser.sessionExpired(body);
    }
  }

  /**
   * {@code GET ?v-r=init} - the request the client engine sends to create a UI.
   *
   * @return the response; {@link #ui(Response)} reads the UI from it
   */
  Response initRequest(String location) {
    return send(HttpRequest.newBuilder(base.resolve("?" + ApplicationConstants.REQUEST_TYPE_PARAMETER
            + "=" + ApplicationConstants.REQUEST_TYPE_INIT + "&location=" + encode(location)
            + "&query="))
        .GET());
  }

  /** As {@link #initRequest(String)}, on a thread of the HTTP client. */
  CompletableFuture<Response> initRequestAsync(String location) {
    return sendAsync(HttpRequest.newBuilder(base.resolve("?" + ApplicationConstants.REQUEST_TYPE_PARAMETER
            + "=" + ApplicationConstants.REQUEST_TYPE_INIT + "&location=" + encode(location)
            + "&query="))
        .GET());
  }

  /** Creates a UI and navigates it to {@code route}, as the client engine does on a page load. */
  ClientUi open(String route) {
    Response init = initRequest(route);
    if (init.status() != HttpStatus.OK.code()) {
      throw new IllegalStateException("v-r=init answered " + init.status() + ": " + init.body());
    }
    ClientUi ui = ui(init);
    Response navigation = uidl(ui, navigate(ui, route, ""));
    if (navigation.status() != HttpStatus.OK.code() || navigation.sessionExpired()) {
      throw new IllegalStateException("the navigation to " + route + " failed: " + navigation.body());
    }
    return ui;
  }

  /** The UI a {@code v-r=init} response describes. */
  static ClientUi ui(Response init) {
    JsonNode appConfig = JSON.readTree(init.body()).get("appConfig");
    JsonNode uidl = appConfig.get("uidl");
    ClientUi ui = new ClientUi(appConfig.get(ApplicationConstants.UI_ID_PARAMETER).asInt(),
        uidl.get(ApplicationConstants.UIDL_SECURITY_TOKEN_ID).asString(),
        uidl.get(ApplicationConstants.UIDL_PUSH_ID).asString());
    ui.absorb((ObjectNode) uidl);
    return ui;
  }

  /** A UIDL request of {@code ui} carrying the given RPC invocations. */
  Response uidl(ClientUi ui, String... rpc) {
    Response response = send(uidlRequest(ui, rpc));
    ui.afterRequest(response);
    return response;
  }

  /** As {@link #uidl(ClientUi, String...)}, on a thread of the HTTP client. */
  CompletableFuture<Response> uidlAsync(ClientUi ui, String... rpc) {
    return sendAsync(uidlRequest(ui, rpc)).thenApply(response -> {
      ui.afterRequest(response);
      return response;
    });
  }

  /** The UIDL message of {@code ui} carrying the given RPC invocations - over XHR or push. */
  static String uidlMessage(ClientUi ui, String... rpc) {
    ObjectNode message = JSON.createObjectNode();
    message.put(ApplicationConstants.CSRF_TOKEN, ui.csrfToken);
    ArrayNode invocations = message.putArray(ApplicationConstants.RPC_INVOCATIONS);
    for (String invocation : rpc) {
      invocations.add(JSON.readTree(invocation));
    }
    message.put(ApplicationConstants.SERVER_SYNC_ID, ui.syncId);
    message.put(ApplicationConstants.CLIENT_TO_SERVER_ID, ui.clientId);
    return message.toString();
  }

  private HttpRequest.Builder uidlRequest(ClientUi ui, String... rpc) {
    String message = uidlMessage(ui, rpc);
    return HttpRequest.newBuilder(base.resolve("?" + ApplicationConstants.REQUEST_TYPE_PARAMETER + "="
            + ApplicationConstants.REQUEST_TYPE_UIDL + "&" + ApplicationConstants.UI_ID_PARAMETER + "="
            + ui.uiId))
        .header(CONTENT_TYPE_HEADER, MediaType.APPLICATION_JSON.mime() + "; charset=UTF-8")
        .POST(HttpRequest.BodyPublishers.ofString(message));
  }

  // ── RPC invocations the client engine sends ───────────────────────

  /** The {@code ui-navigate} event the client engine sends for a navigation. */
  static String navigate(ClientUi ui, String route, String trigger) {
    return "{\"type\":\"event\",\"node\":" + ui.rootNode + ",\"event\":\"ui-navigate\",\"data\":"
        + "{\"route\":\"" + route + "\",\"query\":\"\",\"appShellTitle\":\"\","
        + "\"historyState\":{\"idx\":1},\"trigger\":\"" + trigger + "\"}}";
  }

  /** The property synchronisation a text field sends when its value changes. */
  static String setValue(ClientUi ui, String elementId, String value) {
    return "{\"type\":\"mSync\",\"node\":" + ui.node(elementId) + ",\"feature\":"
        + NodeFeatureRegistry.getId(ElementPropertyMap.class) + ",\"property\":\"value\","
        + "\"value\":" + JSON.valueToTree(value) + "}";
  }

  /** A DOM event of the element with the given id. */
  static String event(ClientUi ui, String elementId, String eventName) {
    return "{\"type\":\"event\",\"node\":" + ui.node(elementId) + ",\"event\":\"" + eventName
        + "\",\"data\":{}}";
  }

  // ── push ──────────────────────────────────────────────────────────

  /**
   * Opens the push WebSocket of {@code ui} with the session cookie the browser holds now, the
   * way vaadinPush.js does: Atmosphere's WebSocket transport with message-length tracking.
   * Returns once the handshake was answered.
   */
  PushSocket openPush(ClientUi ui) {
    try {
      return openPushAsync(ui).get(TIMEOUT.toSeconds(), TimeUnit.SECONDS);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException(e);
    } catch (ExecutionException | TimeoutException e) {
      throw new IllegalStateException("the push WebSocket could not be opened", e);
    }
  }

  /** As {@link #openPush(ClientUi)}, without waiting for the handshake. */
  CompletableFuture<PushSocket> openPushAsync(ClientUi ui) {
    URI push = URI.create("ws://" + base.getHost() + ":" + base.getPort() + "/VAADIN/push?"
        + ApplicationConstants.REQUEST_TYPE_PARAMETER + "=" + ApplicationConstants.REQUEST_TYPE_PUSH
        + "&" + ApplicationConstants.UI_ID_PARAMETER + "=" + ui.uiId
        + "&" + ApplicationConstants.PUSH_ID_PARAMETER + "=" + ui.pushId
        + "&X-Atmosphere-tracking-id=0&X-Atmosphere-Framework=3.1.5-javascript"
        + "&X-Atmosphere-Transport=websocket&X-Atmosphere-TrackMessageSize=true"
        + "&Content-Type=" + encode(MediaType.APPLICATION_JSON.mime() + "; charset=UTF-8")
        + "&X-atmo-protocol=true");
    PushSocket socket = new PushSocket();
    WebSocket.Builder builder = http.newWebSocketBuilder().connectTimeout(TIMEOUT);
    String cookie = sessionId;
    if (cookie != null) {
      builder.header(COOKIE_HEADER, SESSION_COOKIE + "=" + cookie);
    }
    return builder.buildAsync(push, socket).thenApply(webSocket -> socket);
  }

  /** The browser's end of a push WebSocket: what arrived, and whether the server closed it. */
  static final class PushSocket implements WebSocket.Listener {

    private final BlockingQueue<String> messages = new LinkedBlockingQueue<>();
    private final CompletableFuture<Integer> closed = new CompletableFuture<>();
    private final StringBuilder partial = new StringBuilder();
    private volatile WebSocket webSocket;

    @Override
    public void onOpen(WebSocket socket) {
      webSocket = socket;
      socket.request(1);
    }

    @Override
    public CompletionStage<?> onText(WebSocket socket, CharSequence data, boolean last) {
      synchronized (partial) {
        partial.append(data);
        if (last) {
          messages.add(partial.toString());
          partial.setLength(0);
        }
      }
      socket.request(1);
      return null;
    }

    @Override
    public CompletionStage<?> onClose(WebSocket socket, int statusCode, String reason) {
      closed.complete(statusCode);
      return null;
    }

    @Override
    public void onError(WebSocket socket, Throwable error) {
      closed.complete(-1);
    }

    /** Waits for a message that satisfies {@code wanted}; earlier messages are dropped. */
    Optional<String> awaitMessage(Predicate<String> wanted, Duration timeout) {
      long deadline = System.nanoTime() + timeout.toNanos();
      try {
        while (true) {
          long left = deadline - System.nanoTime();
          if (left <= 0) {
            return Optional.empty();
          }
          String message = messages.poll(left, TimeUnit.NANOSECONDS);
          if (message != null && wanted.test(message)) {
            return Optional.of(message);
          }
        }
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        return Optional.empty();
      }
    }

    /** Waits until the server closed the socket. */
    boolean awaitClosed(Duration timeout) {
      try {
        closed.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
        return true;
      } catch (TimeoutException e) {
        return false;
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        return false;
      } catch (ExecutionException e) {
        return true;
      }
    }

    boolean isClosed() {
      return closed.isDone();
    }

    /**
     * Sends a UIDL message over the socket, as the client engine does when it does not send
     * through XHR, in Atmosphere's length-tracking frame.
     *
     * @return {@code false} when the socket no longer accepts messages
     */
    boolean sendUidl(String message) {
      WebSocket socket = webSocket;
      if (socket == null || isClosed() || socket.isOutputClosed()) {
        return false;
      }
      try {
        socket.sendText(message.length() + "|" + message, true)
            .get(TIMEOUT.toSeconds(), TimeUnit.SECONDS);
        return true;
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        return false;
      } catch (ExecutionException | TimeoutException e) {
        return false;
      }
    }

    void abort() {
      WebSocket socket = webSocket;
      if (socket != null) {
        socket.abort();
      }
    }
  }

  // ── a UI as the client engine knows it ───────────────────────────

  /** A UI as the client engine knows it: ids, tokens, sync state and the node of each element id. */
  static final class ClientUi {
    final int uiId;
    final String csrfToken;
    final String pushId;
    /** The node of the UI's root element. */
    final int rootNode = 1;
    private final Map<String, Integer> nodesByElementId = new HashMap<>();
    private volatile int syncId;
    private volatile int clientId;

    ClientUi(int uiId, String csrfToken, String pushId) {
      this.uiId = uiId;
      this.csrfToken = csrfToken;
      this.pushId = pushId;
    }

    /** The state node of the element with the given id, as the server announced it. */
    int node(String elementId) {
      Integer node = nodesByElementId.get(elementId);
      if (node == null) {
        throw new IllegalStateException("the server announced no element with id " + elementId
            + "; known: " + nodesByElementId.keySet());
      }
      return node;
    }

    private void afterRequest(Response response) {
      if (response.status() == HttpStatus.OK.code() && isUidl(response.body())
          && !response.sessionExpired()) {
        clientId++;
        absorb(response.uidl());
      }
    }

    /** Takes the sync id and the element ids of a UIDL message. */
    private void absorb(ObjectNode uidl) {
      JsonNode sync = uidl.get(ApplicationConstants.SERVER_SYNC_ID);
      if (sync != null) {
        syncId = sync.asInt();
      }
      JsonNode changes = uidl.get("changes");
      if (changes == null) {
        return;
      }
      for (JsonNode change : changes) {
        JsonNode key = change.get("key");
        JsonNode value = change.get("value");
        if (key != null && "id".equals(key.asString()) && value != null && value.isString()) {
          nodesByElementId.put(value.asString(), change.get("node").asInt());
        }
      }
    }
  }

  // ── plumbing ──────────────────────────────────────────────────────

  private Response send(HttpRequest.Builder request) {
    try {
      return absorb(http.send(withCookie(request).timeout(TIMEOUT).build(),
          HttpResponse.BodyHandlers.ofString()));
    } catch (IOException e) {
      throw new IllegalStateException("the request failed", e);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException(e);
    }
  }

  private CompletableFuture<Response> sendAsync(HttpRequest.Builder request) {
    return http.sendAsync(withCookie(request).timeout(TIMEOUT).build(),
        HttpResponse.BodyHandlers.ofString()).thenApply(this::absorb);
  }

  private HttpRequest.Builder withCookie(HttpRequest.Builder request) {
    String cookie = sessionId;
    return cookie == null ? request : request.header(COOKIE_HEADER, SESSION_COOKIE + "=" + cookie);
  }

  /** Takes a session cookie the response sets, as the browser does. */
  private Response absorb(HttpResponse<String> response) {
    Optional<String> set = response.headers().allValues(SET_COOKIE_HEADER).stream()
        .map(header -> header.split(";", 2)[0].trim())
        .filter(pair -> pair.startsWith(SESSION_COOKIE + "="))
        .map(pair -> pair.substring(SESSION_COOKIE.length() + 1))
        .reduce((first, second) -> second);
    set.ifPresent(value -> sessionId = value);
    return new Response(response.statusCode(), response.body(), set);
  }

  /** A UIDL answer: a JSON message, with or without the {@code for(;;);} guard of push. */
  static boolean isUidl(String body) {
    return body.startsWith(UIDL_PREFIX) || body.startsWith("{");
  }

  static ObjectNode uidl(String body) {
    String json = body.startsWith(UIDL_PREFIX) ? body.substring(UIDL_PREFIX.length()) : body;
    JsonNode parsed = JSON.readTree(json);
    return (ObjectNode) (parsed.isArray() ? parsed.get(0) : parsed);
  }

  /** Whether a UIDL or push message tells the client that its session or UI is gone. */
  static boolean sessionExpired(String message) {
    return message.contains("\"" + JsonConstants.META_SESSION_EXPIRED + "\":true");
  }

  private static String encode(String value) {
    return URLEncoder.encode(value, StandardCharsets.UTF_8);
  }
}
