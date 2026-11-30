package io.kestra.webserver.filter;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

import io.kestra.core.junit.annotations.KestraTest;
import io.kestra.webserver.services.OidcAuthService;

import io.micronaut.context.annotation.Property;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.http.cookie.Cookie;
import io.micronaut.reactor.http.client.ReactorHttpClient;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

@KestraTest
@Property(name = "kestra.server.oidc.enabled", value = "true")
@Property(name = "kestra.server.oidc.issuer", value = "https://idp.example.com")
@Property(name = "kestra.server.oidc.client-id", value = "kestra")
@Property(name = "kestra.server.oidc.client-secret", value = "client-secret")
@Property(name = "kestra.server.oidc.redirect-uri", value = "http://localhost:9095/api/v1/oidc/callback")
@Property(name = "kestra.server.oidc.allowed-domains", value = "example.com")
class OidcAuthenticationFilterTest {
    @Inject
    @Client("/")
    private ReactorHttpClient client;

    @Inject
    private OidcAuthService oidcAuthService;

    @Test
    void shouldAuthenticateAnApiRequestWithAnOidcSessionCookie() {
        // Given a session issued by the OIDC login
        String token = oidcAuthService.sessionToken("user-1", "admin@example.com", Instant.now(), Duration.ofHours(1));

        // When
        var response = client.toBlocking().exchange(
            HttpRequest.GET("/api/v1/configs")
                .header("Authorization", "")
                .cookie(Cookie.of(OidcAuthService.OIDC_SESSION_COOKIE_NAME, token))
        );

        // Then
        assertThat(response.getStatus().getCode()).isEqualTo(HttpStatus.OK.getCode());
    }

    @Test
    void shouldRejectAnApiRequestWithAForgedOidcSessionCookie() {
        // Given a cookie this instance never signed
        String token = oidcAuthService.sessionToken("user-1", "admin@example.com", Instant.now(), Duration.ofHours(1)) + "forged";

        // When
        HttpClientResponseException exception = assertThrows(
            HttpClientResponseException.class,
            () -> client.toBlocking().exchange(
                HttpRequest.GET("/api/v1/configs")
                    .header("Authorization", "")
                    .cookie(Cookie.of(OidcAuthService.OIDC_SESSION_COOKIE_NAME, token))
            )
        );

        // Then
        assertThat(exception.getStatus().getCode()).isEqualTo(HttpStatus.UNAUTHORIZED.getCode());
    }

    @Test
    void shouldRejectMalformedSessionCookiesWithUnauthorized() {
        // Given cookies that were never issued by this instance
        String valid = oidcAuthService.sessionToken("user-1", "admin@example.com", Instant.now(), Duration.ofHours(1));
        String otherThanLast = valid.substring(0, valid.length() - 1) + ("A".equals(valid.substring(valid.length() - 1)) ? "B" : "A");
        String otherThanFirst = ("A".equals(valid.substring(0, 1)) ? "B" : "A") + valid.substring(1);
        List<String> cookies = List.of(
            "garbage",
            ".",
            "abc.",
            "!!!.???",
            valid.substring(0, valid.length() / 2),
            otherThanLast,
            otherThanFirst
        );

        // When/Then an unusable cookie is a missing credential, never a server error
        for (String cookie : cookies) {
            HttpClientResponseException exception = assertThrows(
                HttpClientResponseException.class,
                () -> client.toBlocking().exchange(
                    HttpRequest.GET("/api/v1/configs")
                        .header("Authorization", "")
                        .cookie(Cookie.of(OidcAuthService.OIDC_SESSION_COOKIE_NAME, cookie))
                )
            );

            assertThat(exception.getStatus().getCode()).as("cookie %s", cookie).isEqualTo(HttpStatus.UNAUTHORIZED.getCode());
        }
    }

    @Test
    void shouldKeepTheLoginEndpointPublic() {
        // When
        var response = client.toBlocking().exchange(HttpRequest.GET("/api/v1/oidc/callback").header("Authorization", ""), String.class);

        // Then the filter lets the request through: the endpoint itself answers with its own redirect
        assertThat(response.getStatus().getCode()).isNotEqualTo(HttpStatus.UNAUTHORIZED.getCode());
    }

    @Test
    void shouldAdvertiseOidcOnTheLoginConfiguration() {
        // When
        var response = client.toBlocking().exchange(HttpRequest.GET("/api/v1/configs/login").header("Authorization", ""), String.class);

        // Then
        assertThat(response.body()).contains("\"isOidcEnabled\":true");
    }
}
