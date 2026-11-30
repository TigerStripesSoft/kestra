package io.kestra.webserver.services;

import java.time.Duration;
import java.util.List;
import java.util.Locale;

import io.kestra.core.utils.ListUtils;

import io.micronaut.context.annotation.ConfigurationProperties;
import io.micronaut.core.annotation.Nullable;

/**
 * Configuration of the OpenID Connect login of an Open Source instance, bound from {@code kestra.server.oidc}.
 * <p>
 * Every field has a working default except the provider coordinates and the email allowlist, which
 * {@link OidcAuthService} requires when {@link #enabled()} is {@code true}.
 */
@ConfigurationProperties("kestra.server.oidc")
public record OidcConfiguration(
    @Nullable Boolean enabled,
    @Nullable String issuer,
    @Nullable String clientId,
    @Nullable String clientSecret,
    @Nullable String displayName,
    @Nullable List<String> scopes,
    @Nullable String redirectUri,
    @Nullable List<String> allowedEmails,
    @Nullable List<String> allowedDomains,
    @Nullable Boolean requireVerifiedEmail,
    @Nullable Duration sessionTtl,
    @Nullable List<String> allowedAlgorithms
) {
    private static final List<String> DEFAULT_SCOPES = List.of("openid", "email", "profile");
    private static final List<String> DEFAULT_ALGORITHMS = List.of("RS256", "ES256");
    private static final Duration DEFAULT_SESSION_TTL = Duration.ofHours(8);

    public OidcConfiguration {
        displayName = displayName == null || displayName.isBlank() ? "SSO" : displayName.trim();
        scopes = ListUtils.emptyOnNull(scopes).isEmpty() ? DEFAULT_SCOPES : List.copyOf(scopes);
        allowedEmails = normalize(ListUtils.emptyOnNull(allowedEmails));
        allowedDomains = normalize(ListUtils.emptyOnNull(allowedDomains));
        requireVerifiedEmail = requireVerifiedEmail == null || requireVerifiedEmail;
        sessionTtl = sessionTtl == null || sessionTtl.isNegative() || sessionTtl.isZero() ? DEFAULT_SESSION_TTL : sessionTtl;
        allowedAlgorithms = ListUtils.emptyOnNull(allowedAlgorithms).isEmpty() ? DEFAULT_ALGORITHMS : List.copyOf(allowedAlgorithms);
    }

    public boolean isEnabled() {
        return Boolean.TRUE.equals(enabled);
    }

    private static List<String> normalize(List<String> values) {
        return values.stream()
            .filter(value -> value != null && !value.isBlank())
            .map(value -> value.trim().toLowerCase(Locale.ROOT))
            .toList();
    }
}
