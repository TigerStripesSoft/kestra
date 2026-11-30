package io.kestra.webserver.services;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;

import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;

import io.kestra.core.encryption.EncryptionConfig;
import io.kestra.core.serializers.JacksonMapper;
import io.kestra.webserver.configuration.CookiesConfiguration;
import io.kestra.webserver.services.OidcAuthService.AuthorizationRequest;
import io.kestra.webserver.services.OidcAuthService.OidcException;

import io.micronaut.http.HttpRequest;
import io.micronaut.http.MutableHttpRequest;
import io.micronaut.http.cookie.Cookie;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class OidcAuthServiceTest {
    private static OidcTestSupport idp;

    @BeforeAll
    static void startProvider() {
        idp = OidcTestSupport.start();
    }

    @AfterAll
    static void stopProvider() {
        idp.close();
    }

    @Test
    void shouldRedirectToProviderWithStateNonceAndPkce() {
        // Given
        OidcAuthService service = service();

        // When
        AuthorizationRequest authorization = service.authorizationRequest(HttpRequest.GET("/api/v1/oidc/login"), "/flows");

        // Then
        assertThat(authorization.location())
            .startsWith(idp.base() + "/authorize?")
            .contains("response_type=code")
            .contains("client_id=" + OidcTestSupport.CLIENT_ID)
            .contains("scope=openid%20email")
            .contains("code_challenge_method=S256")
            .contains("state=")
            .contains("nonce=");
        assertThat(authorization.stateCookie().getName()).isEqualTo(OidcAuthService.OIDC_STATE_COOKIE_NAME);
        assertThat(authorization.stateCookie().isHttpOnly()).isTrue();
    }

    @Test
    void shouldIssueSessionCookieWhenIdTokenIsValid() {
        // Given
        OidcAuthService service = service();
        AuthorizationRequest authorization = service.authorizationRequest(HttpRequest.GET("/api/v1/oidc/login"), "/flows/company.team/my-flow");
        idp.idToken = idp.sign(validClaims(authorization).build());

        // When
        OidcAuthService.Session session = service.completeLogin(callback(authorization), "the-code", stateOf(authorization));

        // Then
        assertThat(session.email()).isEqualTo("admin@acme.com");
        assertThat(session.redirectPath()).isEqualTo("/flows/company.team/my-flow");
        assertThat(session.cookie().getName()).isEqualTo(OidcAuthService.OIDC_SESSION_COOKIE_NAME);
        assertThat(session.cookie().isHttpOnly()).isTrue();

        var authenticated = HttpRequest.GET("/api/v1/configs").cookie(session.cookie());
        assertThat(service.isAuthenticated(authenticated)).isTrue();
    }

    @Test
    void shouldRejectExpiredStateCookie() throws Exception {
        // Given a login attempt that started ten minutes ago
        OidcAuthService service = service();
        OidcAuthService.StatePayload payload = new OidcAuthService.StatePayload(
            "the-state", "the-nonce", "the-verifier", "", Instant.now().minus(Duration.ofMinutes(10)).getEpochSecond()
        );
        MutableHttpRequest<?> request = HttpRequest.GET("/api/v1/oidc/callback")
            .cookie(Cookie.of(OidcAuthService.OIDC_STATE_COOKIE_NAME, service.signedPayload(JacksonMapper.ofJson().writeValueAsString(payload))));

        // When/Then
        assertThatThrownBy(() -> service.completeLogin(request, "the-code", "the-state"))
            .isInstanceOf(OidcException.class)
            .hasMessageContaining("expired");
    }

    @Test
    void shouldRejectStateThatDoesNotMatchTheLoginAttempt() {
        // Given
        OidcAuthService service = service();
        AuthorizationRequest authorization = service.authorizationRequest(HttpRequest.GET("/api/v1/oidc/login"), null);
        idp.idToken = idp.sign(validClaims(authorization).build());

        // When/Then
        assertThatThrownBy(() -> service.completeLogin(callback(authorization), "the-code", "another-state"))
            .isInstanceOf(OidcException.class)
            .hasMessageContaining("state");
    }

    @Test
    void shouldRejectTamperedStateCookie() {
        // Given
        OidcAuthService service = service();
        AuthorizationRequest authorization = service.authorizationRequest(HttpRequest.GET("/api/v1/oidc/login"), null);
        MutableHttpRequest<?> callback = HttpRequest.GET("/api/v1/oidc/callback")
            .cookie(Cookie.of(OidcAuthService.OIDC_STATE_COOKIE_NAME, authorization.stateCookie().getValue() + "x"));

        // When/Then
        assertThatThrownBy(() -> service.completeLogin(callback, "the-code", stateOf(authorization)))
            .isInstanceOf(OidcException.class)
            .hasMessageContaining("unknown or has expired");
    }

    @Test
    void shouldRejectIdTokenWithAnotherNonce() {
        // Given
        OidcAuthService service = service();
        AuthorizationRequest authorization = service.authorizationRequest(HttpRequest.GET("/api/v1/oidc/login"), null);
        idp.idToken = idp.sign(idp.claims("another-nonce").build());

        // When/Then
        assertThatThrownBy(() -> service.completeLogin(callback(authorization), "the-code", stateOf(authorization)))
            .isInstanceOf(OidcException.class)
            .hasMessageContaining("nonce");
    }

    @Test
    void shouldRejectIdTokenIssuedForAnotherAudience() {
        // Given
        OidcAuthService service = service();
        AuthorizationRequest authorization = service.authorizationRequest(HttpRequest.GET("/api/v1/oidc/login"), null);
        idp.idToken = idp.sign(validClaims(authorization).audience("another-client").build());

        // When/Then
        assertThatThrownBy(() -> service.completeLogin(callback(authorization), "the-code", stateOf(authorization)))
            .isInstanceOf(OidcException.class)
            .hasMessageContaining("client");
    }

    @Test
    void shouldRejectIdTokenIssuedByAnotherIssuer() {
        // Given
        OidcAuthService service = service();
        AuthorizationRequest authorization = service.authorizationRequest(HttpRequest.GET("/api/v1/oidc/login"), null);
        idp.idToken = idp.sign(validClaims(authorization).issuer("https://another-idp.example.com").build());

        // When/Then
        assertThatThrownBy(() -> service.completeLogin(callback(authorization), "the-code", stateOf(authorization)))
            .isInstanceOf(OidcException.class)
            .hasMessageContaining("issuer");
    }

    @Test
    void shouldRejectExpiredIdToken() {
        // Given
        OidcAuthService service = service();
        AuthorizationRequest authorization = service.authorizationRequest(HttpRequest.GET("/api/v1/oidc/login"), null);
        idp.idToken = idp.sign(
            validClaims(authorization)
                .issueTime(Date.from(Instant.now().minus(Duration.ofHours(2))))
                .expirationTime(Date.from(Instant.now().minus(Duration.ofHours(1))))
                .build()
        );

        // When/Then
        assertThatThrownBy(() -> service.completeLogin(callback(authorization), "the-code", stateOf(authorization)))
            .isInstanceOf(OidcException.class)
            .hasMessageContaining("expired");
    }

    @Test
    void shouldRejectIdTokenSignedWithAnotherKey() {
        // Given
        OidcAuthService service = service();
        AuthorizationRequest authorization = service.authorizationRequest(HttpRequest.GET("/api/v1/oidc/login"), null);
        idp.idToken = idp.signWithAnotherKey(validClaims(authorization).build());

        // When/Then
        assertThatThrownBy(() -> service.completeLogin(callback(authorization), "the-code", stateOf(authorization)))
            .isInstanceOf(OidcException.class)
            .hasMessageContaining("signature");
    }

    @Test
    void shouldRejectUnsignedIdToken() {
        // Given an algorithm-confusion attempt: nothing signs the claims
        OidcAuthService service = service();
        AuthorizationRequest authorization = service.authorizationRequest(HttpRequest.GET("/api/v1/oidc/login"), null);
        idp.idToken = new PlainJWT(validClaims(authorization).build()).serialize();

        // When/Then
        assertThatThrownBy(() -> service.completeLogin(callback(authorization), "the-code", stateOf(authorization)))
            .isInstanceOf(OidcException.class)
            .hasMessageContaining("parsed");
    }

    @Test
    void shouldRejectEmailOutsideTheAllowlist() {
        // Given
        OidcAuthService service = service(List.of("someone-else@acme.com"), List.of());
        AuthorizationRequest authorization = service.authorizationRequest(HttpRequest.GET("/api/v1/oidc/login"), null);
        idp.idToken = idp.sign(validClaims(authorization).build());

        // When/Then
        assertThatThrownBy(() -> service.completeLogin(callback(authorization), "the-code", stateOf(authorization)))
            .isInstanceOf(OidcException.class)
            .hasMessageContaining("not allowed");
    }

    @Test
    void shouldAcceptAnyEmailOfAnAllowedDomain() {
        // Given
        OidcAuthService service = service(List.of(), List.of("acme.com"));
        AuthorizationRequest authorization = service.authorizationRequest(HttpRequest.GET("/api/v1/oidc/login"), null);
        idp.idToken = idp.sign(validClaims(authorization).claim("email", "someone@acme.com").build());

        // When
        OidcAuthService.Session session = service.completeLogin(callback(authorization), "the-code", stateOf(authorization));

        // Then
        assertThat(session.email()).isEqualTo("someone@acme.com");
    }

    @Test
    void shouldRejectUnverifiedEmail() {
        // Given
        OidcAuthService service = service();
        AuthorizationRequest authorization = service.authorizationRequest(HttpRequest.GET("/api/v1/oidc/login"), null);
        idp.idToken = idp.sign(validClaims(authorization).claim("email_verified", false).build());

        // When/Then
        assertThatThrownBy(() -> service.completeLogin(callback(authorization), "the-code", stateOf(authorization)))
            .isInstanceOf(OidcException.class)
            .hasMessageContaining("verified");
    }

    @Test
    void shouldRejectExpiredSessionCookie() {
        // Given
        OidcAuthService service = service();
        String token = service.sessionToken("user-1", "admin@acme.com", Instant.now().minus(Duration.ofHours(9)), Duration.ofHours(8));

        // When/Then
        assertThat(service.isAuthenticated(HttpRequest.GET("/api/v1/configs").cookie(Cookie.of(OidcAuthService.OIDC_SESSION_COOKIE_NAME, token))))
            .isFalse();
    }

    @Test
    void shouldRejectTamperedSessionCookie() {
        // Given
        OidcAuthService service = service();
        String token = service.sessionToken("user-1", "admin@acme.com", Instant.now(), Duration.ofHours(8));

        // When/Then
        assertThat(service.isAuthenticated(HttpRequest.GET("/api/v1/configs").cookie(Cookie.of(OidcAuthService.OIDC_SESSION_COOKIE_NAME, token.substring(0, token.length() - 2) + "AA"))))
            .isFalse();
    }

    @Test
    void shouldRejectASignedCookieThatDoesNotHoldASession() {
        // Given cookies this instance really signed, holding something other than a session payload
        OidcAuthService service = service();
        List<String> payloads = List.of(
            "null",
            "123",
            "\"text\"",
            "[]",
            "{}",
            "{\"expiresAt\":\"tomorrow\"}",
            "{\"expiresAt\":{}}"
        );

        // When/Then
        for (String payload : payloads) {
            MutableHttpRequest<?> request = HttpRequest.GET("/api/v1/configs")
                .cookie(Cookie.of(OidcAuthService.OIDC_SESSION_COOKIE_NAME, service.signedPayload(payload)));

            assertThat(service.isAuthenticated(request)).as("signed payload %s", payload).isFalse();
        }
    }

    @Test
    void shouldRefuseToStartWithoutAnAllowlist() {
        assertThatThrownBy(() -> service(List.of(), List.of()))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("allowed-emails");
    }

    @Test
    void shouldRefuseToStartWithoutAProvider() {
        OidcConfiguration incomplete = new OidcConfiguration(
            true, null, null, null, "SSO", List.of(), null, List.of("admin@acme.com"), List.of(), true, Duration.ofHours(8), List.of()
        );

        assertThatThrownBy(() -> new OidcAuthService(incomplete, new EncryptionConfig("key"), new CookiesConfiguration(false), null, null))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("issuer");
    }

    private static OidcAuthService service() {
        return service(List.of("admin@acme.com"), List.of());
    }

    private static OidcAuthService service(List<String> allowedEmails, List<String> allowedDomains) {
        return idp.service(allowedEmails, allowedDomains);
    }

    private static JWTClaimsSet.Builder validClaims(AuthorizationRequest authorization) {
        return idp.claims(nonceOf(authorization));
    }

    private static MutableHttpRequest<?> callback(AuthorizationRequest authorization) {
        return HttpRequest.GET("/api/v1/oidc/callback").cookie(authorization.stateCookie());
    }

    private static String stateOf(AuthorizationRequest authorization) {
        return queryParameter(authorization.location(), "state");
    }

    private static String nonceOf(AuthorizationRequest authorization) {
        return queryParameter(authorization.location(), "nonce");
    }

    private static String queryParameter(String url, String name) {
        for (String pair : URI.create(url).getRawQuery().split("&")) {
            int separator = pair.indexOf('=');
            if (separator > 0 && pair.substring(0, separator).equals(name)) {
                return URLDecoder.decode(pair.substring(separator + 1), StandardCharsets.UTF_8);
            }
        }
        throw new IllegalArgumentException("The authorization redirect has no '%s' parameter.".formatted(name));
    }
}
