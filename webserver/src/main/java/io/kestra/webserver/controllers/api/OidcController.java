package io.kestra.webserver.controllers.api;

import java.util.Objects;

import io.kestra.webserver.services.OidcAuthService;
import io.kestra.webserver.utils.RequestUtils;

import io.micronaut.context.annotation.Requires;
import io.micronaut.context.annotation.Value;
import io.micronaut.core.annotation.Nullable;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MutableHttpResponse;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.annotation.QueryValue;
import io.micronaut.scheduling.TaskExecutors;
import io.micronaut.scheduling.annotation.ExecuteOn;
import io.swagger.v3.oas.annotations.Operation;
import jakarta.inject.Inject;
import lombok.extern.slf4j.Slf4j;

/**
 * Browser navigation endpoints of the OpenID Connect login: they redirect rather than return JSON, and are
 * public because the caller has no session yet.
 */
@Slf4j
@Controller("/api/v1/oidc")
@Requires(property = "kestra.server.oidc.enabled", value = "true")
public class OidcController {
    private static final String LOGIN_FAILED_PATH = "/ui/login?error=oidc";

    private final OidcAuthService oidcAuthService;
    private final String contextPath;

    @Inject
    public OidcController(OidcAuthService oidcAuthService, @Value("${micronaut.server.context-path:}") @Nullable String contextPath) {
        this.oidcAuthService = Objects.requireNonNull(oidcAuthService);
        this.contextPath = RequestUtils.normalizeContextPath(contextPath);
    }

    @Get("/login")
    @ExecuteOn(TaskExecutors.IO)
    @Operation(
        tags = { "Oidc" }, summary = "Start an OpenID Connect login.",
        description = "Redirects the browser to the configured identity provider. Public endpoint: the caller has no session yet."
    )
    public MutableHttpResponse<?> login(HttpRequest<?> request, @Nullable @QueryValue("from") String from) {
        try {
            OidcAuthService.AuthorizationRequest authorization = oidcAuthService.authorizationRequest(request, from);
            return redirect(authorization.location()).cookie(authorization.stateCookie());
        } catch (OidcAuthService.OidcException e) {
            log.warn("Cannot start the OIDC login: {}", e.getMessage());
            return failure(request);
        }
    }

    @Get("/callback")
    @ExecuteOn(TaskExecutors.IO)
    @Operation(
        tags = { "Oidc" }, summary = "Complete an OpenID Connect login.",
        description = "Validates the authorization code, sets the session cookie and redirects the browser back to the UI. Public endpoint, reached by the identity provider."
    )
    public MutableHttpResponse<?> callback(
        HttpRequest<?> request,
        @Nullable @QueryValue("code") String code,
        @Nullable @QueryValue("state") String state,
        @Nullable @QueryValue("error") String error
    ) {
        if (error != null) {
            log.warn("The identity provider refused the OIDC login: {}", error);
            return failure(request);
        }
        if (code == null || code.isBlank() || state == null || state.isBlank()) {
            log.warn("The identity provider called the OIDC callback without an authorization code.");
            return failure(request);
        }

        try {
            OidcAuthService.Session session = oidcAuthService.completeLogin(request, code, state);
            log.debug("OIDC login succeeded for '{}'.", session.email());
            return redirect(contextPath + "/ui" + session.redirectPath())
                .cookie(session.cookie())
                .cookie(session.flagCookie())
                .cookie(oidcAuthService.clearStateCookie(request));
        } catch (OidcAuthService.OidcException e) {
            log.warn("OIDC login failed: {}", e.getMessage());
            return failure(request);
        }
    }

    private MutableHttpResponse<?> failure(HttpRequest<?> request) {
        return redirect(contextPath + LOGIN_FAILED_PATH).cookie(oidcAuthService.clearStateCookie(request));
    }

    private static MutableHttpResponse<?> redirect(String location) {
        // 302 rather than the 301 of HttpResponse.redirect(URI): a cached permanent redirect would replay
        // a login or callback URL long after it stopped being valid.
        return HttpResponse.status(HttpStatus.FOUND)
            .header(HttpHeaders.LOCATION, location)
            .header(HttpHeaders.CACHE_CONTROL, "no-store");
    }
}
