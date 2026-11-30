package io.kestra.webserver.controllers.api;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.List;

import io.kestra.webserver.services.BasicAuthService;
import io.kestra.webserver.services.OidcAuthService;
import io.kestra.webserver.services.OidcTestSupport;

import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MutableHttpResponse;
import io.micronaut.http.cookie.Cookie;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class OidcControllerTest {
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
    void shouldRedirectToTheProviderFromTheLoginEndpoint() {
        // When
        MutableHttpResponse<?> response = controller().login(HttpRequest.GET("/kestra/api/v1/oidc/login"), "/flows");

        // Then
        assertThat(response.getStatus().getCode()).isEqualTo(HttpStatus.FOUND.getCode());
        assertThat(response.getHeaders().get(HttpHeaders.LOCATION)).startsWith(idp.base() + "/authorize?");
        assertThat(response.getHeaders().get(HttpHeaders.CACHE_CONTROL)).isEqualTo("no-store");
        assertThat(response.getCookies().findCookie(OidcAuthService.OIDC_STATE_COOKIE_NAME)).isPresent();
    }

    @Test
    void shouldSetTheSessionCookieAndRedirectToTheRequestedPage() {
        // Given
        OidcController controller = controller();
        MutableHttpResponse<?> login = controller.login(HttpRequest.GET("/kestra/api/v1/oidc/login"), "/flows/company.team/my-flow");
        String location = login.getHeaders().get(HttpHeaders.LOCATION);
        Cookie stateCookie = login.getCookies().findCookie(OidcAuthService.OIDC_STATE_COOKIE_NAME).orElseThrow();
        idp.idToken = idp.sign(idp.claims(queryParameter(location, "nonce")).build());

        // When
        MutableHttpResponse<?> callback = controller.callback(
            HttpRequest.GET("/kestra/api/v1/oidc/callback").cookie(stateCookie),
            "the-code",
            queryParameter(location, "state"),
            null
        );

        // Then
        assertThat(callback.getStatus().getCode()).isEqualTo(HttpStatus.FOUND.getCode());
        assertThat(callback.getHeaders().get(HttpHeaders.LOCATION)).isEqualTo("/kestra/ui/flows/company.team/my-flow");
        assertThat(callback.getCookies().findCookie(OidcAuthService.OIDC_SESSION_COOKIE_NAME)).isPresent();
        assertThat(callback.getCookies().findCookie(OidcAuthService.OIDC_STATE_COOKIE_NAME)).isPresent();
        // Without the flag the UI would consider the browser signed out and send it back to the login page.
        assertThat(callback.getCookies().findCookie(BasicAuthService.BASIC_AUTH_FLAG_COOKIE_NAME))
            .hasValueSatisfying(cookie ->
            {
                assertThat(cookie.getValue()).isEqualTo("true");
                assertThat(cookie.isHttpOnly()).isFalse();
            });
    }

    @Test
    void shouldIgnoreAFromParameterThatIsNotALocalPath() {
        // Given
        OidcController controller = controller();
        MutableHttpResponse<?> login = controller.login(HttpRequest.GET("/kestra/api/v1/oidc/login"), "https://attacker.example.com/steal");
        String location = login.getHeaders().get(HttpHeaders.LOCATION);
        Cookie stateCookie = login.getCookies().findCookie(OidcAuthService.OIDC_STATE_COOKIE_NAME).orElseThrow();
        idp.idToken = idp.sign(idp.claims(queryParameter(location, "nonce")).build());

        // When
        MutableHttpResponse<?> callback = controller.callback(
            HttpRequest.GET("/kestra/api/v1/oidc/callback").cookie(stateCookie),
            "the-code",
            queryParameter(location, "state"),
            null
        );

        // Then
        assertThat(callback.getHeaders().get(HttpHeaders.LOCATION)).isEqualTo("/kestra/ui");
    }

    @Test
    void shouldRedirectToTheLoginPageWhenTheIdentityProviderRefuses() {
        // When
        MutableHttpResponse<?> response = controller().callback(HttpRequest.GET("/kestra/api/v1/oidc/callback"), null, null, "access_denied");

        // Then
        assertThat(response.getStatus().getCode()).isEqualTo(HttpStatus.FOUND.getCode());
        assertThat(response.getHeaders().get(HttpHeaders.LOCATION)).isEqualTo("/kestra/ui/login?error=oidc");
    }

    @Test
    void shouldRedirectToTheLoginPageWhenTheCallbackHasNoCode() {
        // When
        MutableHttpResponse<?> response = controller().callback(HttpRequest.GET("/kestra/api/v1/oidc/callback"), null, "state", null);

        // Then
        assertThat(response.getHeaders().get(HttpHeaders.LOCATION)).isEqualTo("/kestra/ui/login?error=oidc");
    }

    @Test
    void shouldRedirectToTheLoginPageWhenTheStateDoesNotMatch() {
        // Given
        OidcController controller = controller();
        MutableHttpResponse<?> login = controller.login(HttpRequest.GET("/kestra/api/v1/oidc/login"), null);
        String location = login.getHeaders().get(HttpHeaders.LOCATION);
        Cookie stateCookie = login.getCookies().findCookie(OidcAuthService.OIDC_STATE_COOKIE_NAME).orElseThrow();
        idp.idToken = idp.sign(idp.claims(queryParameter(location, "nonce")).build());

        // When
        MutableHttpResponse<?> callback = controller.callback(
            HttpRequest.GET("/kestra/api/v1/oidc/callback").cookie(stateCookie),
            "the-code",
            "another-state",
            null
        );

        // Then
        assertThat(callback.getHeaders().get(HttpHeaders.LOCATION)).isEqualTo("/kestra/ui/login?error=oidc");
        assertThat(callback.getCookies().findCookie(OidcAuthService.OIDC_SESSION_COOKIE_NAME)).isEmpty();
    }

    private static OidcController controller() {
        return new OidcController(idp.service(List.of("admin@acme.com"), List.of()), "/kestra");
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
