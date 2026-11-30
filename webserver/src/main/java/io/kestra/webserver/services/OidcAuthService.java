package io.kestra.webserver.services;

import java.io.IOException;
import java.io.Serial;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import io.kestra.core.encryption.EncryptionConfig;
import io.kestra.core.exceptions.KestraRuntimeException;
import io.kestra.core.serializers.JacksonMapper;
import io.kestra.core.utils.AuthUtils;
import io.kestra.webserver.configuration.CookiesConfiguration;
import io.kestra.webserver.utils.RequestUtils;

import io.micronaut.context.annotation.Context;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.annotation.Value;
import io.micronaut.core.annotation.Nullable;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.cookie.Cookie;
import io.micronaut.http.cookie.SameSite;
import jakarta.inject.Inject;
import lombok.extern.slf4j.Slf4j;

/**
 * Signs a browser into the single Open Source account through an external OpenID Connect provider.
 * <p>
 * The session is a self-contained signed cookie rather than a server-side store, so any webserver node
 * sharing {@code kestra.encryption.secret-key} accepts it. Identity provider tokens are used once at
 * login and never stored.
 */
@Slf4j
@Context
@Requires(property = "kestra.server.oidc.enabled", value = "true")
public class OidcAuthService {
    public static final String OIDC_SESSION_COOKIE_NAME = "OIDC_AUTH";
    public static final String OIDC_STATE_COOKIE_NAME = "OIDC_STATE";

    // Prepended to what the HMAC signs, so a value signed for another purpose cannot be replayed as a session.
    private static final String SIGNATURE_CONTEXT = "kestra-oss-session-v1";
    private static final String CALLBACK_PATH = "/api/v1/oidc/callback";
    private static final Duration STATE_TTL = Duration.ofMinutes(5);
    private static final Duration DISCOVERY_TTL = Duration.ofHours(1);
    private static final Duration JWKS_MIN_REFRESH = Duration.ofSeconds(60);
    private static final Duration JWKS_REFRESH_THROTTLE = Duration.ofSeconds(10);
    private static final Duration CLOCK_SKEW = Duration.ofSeconds(60);
    private static final Duration HTTP_TIMEOUT = Duration.ofSeconds(10);
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final OidcConfiguration configuration;
    private final CookiesConfiguration cookiesConfiguration;
    private final String encryptionKey;
    private final String redirectUri;
    private final HttpClient httpClient = HttpClient.newBuilder().connectTimeout(HTTP_TIMEOUT).build();

    private volatile CachedDiscovery discovery;
    private volatile CachedJwks jwks;

    @Inject
    public OidcAuthService(
        OidcConfiguration configuration,
        EncryptionConfig encryptionConfig,
        CookiesConfiguration cookiesConfiguration,
        @Nullable @Value("${kestra.url:}") String kestraUrl,
        @Nullable @Value("${micronaut.server.context-path:}") String contextPath
    ) {
        this.configuration = Objects.requireNonNull(configuration);
        this.cookiesConfiguration = Objects.requireNonNull(cookiesConfiguration);
        this.encryptionKey = encryptionConfig.asOptional()
            .filter(key -> !key.isBlank())
            .orElseThrow(() -> new IllegalStateException(
                "OIDC is enabled but no encryption key is configured. Set 'kestra.encryption.secret-key' to the same value on every webserver instance."
            ));

        requireText(configuration.issuer(), "'kestra.server.oidc.issuer' is not set. Set it to the issuer URL of your identity provider.");
        requireText(configuration.clientId(), "'kestra.server.oidc.client-id' is not set. Set it to the client identifier registered at your identity provider.");
        requireText(configuration.clientSecret(), "'kestra.server.oidc.client-secret' is not set. Set it to the client secret registered at your identity provider.");
        this.redirectUri = resolveRedirectUri(configuration.redirectUri(), kestraUrl, RequestUtils.normalizeContextPath(contextPath));

        if (configuration.allowedEmails().isEmpty() && configuration.allowedDomains().isEmpty()) {
            throw new IllegalStateException(
                "OIDC is enabled but no identity is allowed to sign in. Set 'kestra.server.oidc.allowed-emails' or "
                    + "'kestra.server.oidc.allowed-domains', otherwise every identity the provider authenticates gets the single Kestra account."
            );
        }
    }

    /**
     * Builds the redirect to the identity provider, and the short-lived cookie binding the following callback
     * to this attempt.
     *
     * @param from the UI path to return to after a successful login, ignored when it is not a local path
     */
    public AuthorizationRequest authorizationRequest(HttpRequest<?> request, @Nullable String from) {
        Discovery discovered = discovery();
        String state = randomToken();
        String nonce = randomToken();
        String codeVerifier = randomToken();

        String separator = discovered.authorizationEndpoint().contains("?") ? "&" : "?";
        String location = discovered.authorizationEndpoint() + separator
            + "response_type=code"
            + "&client_id=" + encode(configuration.clientId())
            + "&redirect_uri=" + encode(redirectUri)
            + "&scope=" + encode(String.join(" ", configuration.scopes()))
            + "&state=" + encode(state)
            + "&nonce=" + encode(nonce)
            + "&code_challenge=" + encode(codeChallenge(codeVerifier))
            + "&code_challenge_method=S256";

        StatePayload payload = new StatePayload(state, nonce, codeVerifier, safeFrom(from), Instant.now().getEpochSecond());
        return new AuthorizationRequest(location, cookie(request, OIDC_STATE_COOKIE_NAME, signedPayload(toJson(payload)), STATE_TTL));
    }

    /**
     * Completes the authorization-code flow: verifies the attempt, exchanges the code, validates the ID token
     * and the email allowlist, then mints the session cookie.
     *
     * @throws OidcException when the login is refused, with a message safe to log
     */
    public Session completeLogin(HttpRequest<?> request, String code, String state) {
        StatePayload payload = verifiedCookie(request, OIDC_STATE_COOKIE_NAME, StatePayload.class)
            .orElseThrow(() -> new OidcException("The login attempt is unknown or has expired. Start the login again from this instance."));

        if (Instant.now().getEpochSecond() - payload.issuedAt() > STATE_TTL.toSeconds()) {
            throw new OidcException("The login attempt has expired. Start the login again from this instance.");
        }
        if (!AuthUtils.constantTimeEquals(payload.state(), state)) {
            throw new OidcException("The login state does not match the attempt this browser started.");
        }

        JWTClaimsSet claims = verifyIdToken(exchangeCode(code, payload.codeVerifier()), payload.nonce());
        String email = authorizedEmail(claims);
        String subject = claims.getSubject();
        if (subject == null || subject.isBlank()) {
            throw new OidcException("The ID token has no subject, so the identity cannot be recorded.");
        }

        String token = sessionToken(subject, email, Instant.now(), configuration.sessionTtl());
        return new Session(
            cookie(request, OIDC_SESSION_COOKIE_NAME, token, configuration.sessionTtl()),
            authenticatedFlagCookie(request),
            safeFrom(payload.from()),
            email
        );
    }

    /**
     * Whether the request carries a valid, unexpired session issued by {@link #completeLogin}.
     */
    public boolean isAuthenticated(HttpRequest<?> request) {
        return verifiedCookie(request, OIDC_SESSION_COOKIE_NAME, SessionPayload.class)
            .map(session -> session.expiresAt() > Instant.now().getEpochSecond())
            .orElse(false);
    }

    /**
     * Mints the value of {@value #OIDC_SESSION_COOKIE_NAME} for an identity.
     */
    public String sessionToken(String subject, String email, Instant issuedAt, Duration ttl) {
        return signedPayload(toJson(new SessionPayload(subject, email, issuedAt.getEpochSecond(), issuedAt.plus(ttl).getEpochSecond())));
    }

    public Cookie clearStateCookie(HttpRequest<?> request) {
        return cookie(request, OIDC_STATE_COOKIE_NAME, "", Duration.ZERO);
    }

    /**
     * Returns {@code from} when it is a path of this instance, and an empty string otherwise, so a crafted
     * {@code from} cannot turn the callback into an open redirect.
     */
    public static String safeFrom(@Nullable String from) {
        if (from == null || from.isBlank()) {
            return "";
        }
        String candidate = from.trim();
        if (!candidate.startsWith("/") || candidate.startsWith("//")) {
            return "";
        }
        for (int i = 0; i < candidate.length(); i++) {
            char character = candidate.charAt(i);
            if (character == '\\' || Character.isISOControl(character)) {
                return "";
            }
        }
        return candidate;
    }

    private JWTClaimsSet verifyIdToken(String idToken, String expectedNonce) {
        SignedJWT jwt;
        try {
            jwt = SignedJWT.parse(idToken);
        } catch (ParseException e) {
            throw new OidcException("The identity provider returned an ID token that cannot be parsed.", e);
        }

        JWSAlgorithm algorithm = jwt.getHeader().getAlgorithm();
        if (algorithm == null || !configuration.allowedAlgorithms().contains(algorithm.getName())) {
            throw new OidcException(
                "The identity provider signed the ID token with '%s', which 'kestra.server.oidc.allowed-algorithms' does not allow."
                    .formatted(algorithm == null ? "none" : algorithm.getName())
            );
        }

        JWK key = signingKey(jwt, algorithm);
        try {
            JWSVerifier verifier = verifier(algorithm, key);
            if (!jwt.verify(verifier)) {
                throw new OidcException("The ID token signature does not match the key published by the identity provider.");
            }
        } catch (JOSEException e) {
            throw new OidcException(
                "The ID token signed with '%s' cannot be verified with the key the identity provider publishes.".formatted(algorithm.getName()),
                e
            );
        }

        JWTClaimsSet claims;
        try {
            claims = jwt.getJWTClaimsSet();
        } catch (ParseException e) {
            throw new OidcException("The identity provider returned an ID token with unreadable claims.", e);
        }
        validateClaims(claims, expectedNonce);
        return claims;
    }

    private static JWSVerifier verifier(JWSAlgorithm algorithm, JWK key) throws JOSEException {
        String name = algorithm.getName();
        if (name.startsWith("RS") || name.startsWith("PS")) {
            return new RSASSAVerifier(key.toRSAKey());
        }
        if (name.startsWith("ES")) {
            return new ECDSAVerifier(key.toECKey());
        }
        throw new OidcException("The ID token signature algorithm '%s' is not supported.".formatted(name));
    }

    private void validateClaims(JWTClaimsSet claims, String expectedNonce) {
        try {
            if (!normalizeIssuer(configuration.issuer()).equals(normalizeIssuer(claims.getIssuer()))) {
                throw new OidcException("The ID token was issued by '%s', which is not the configured issuer.".formatted(claims.getIssuer()));
            }
            List<String> audience = claims.getAudience();
            if (audience == null || !audience.contains(configuration.clientId())) {
                throw new OidcException("The ID token was not issued for the client '%s'.".formatted(configuration.clientId()));
            }
            String authorizedParty = claims.getStringClaim("azp");
            if (authorizedParty != null && !authorizedParty.equals(configuration.clientId())) {
                throw new OidcException("The ID token was issued for another authorized party.");
            }

            Instant now = Instant.now();
            if (claims.getExpirationTime() == null || now.isAfter(claims.getExpirationTime().toInstant().plus(CLOCK_SKEW))) {
                throw new OidcException("The ID token has expired.");
            }
            if (claims.getIssueTime() != null && claims.getIssueTime().toInstant().isAfter(now.plus(CLOCK_SKEW))) {
                throw new OidcException("The ID token was issued in the future.");
            }
            if (!AuthUtils.constantTimeEquals(expectedNonce, claims.getStringClaim("nonce"))) {
                throw new OidcException("The ID token nonce does not match the attempt this browser started.");
            }
        } catch (ParseException e) {
            throw new OidcException("The identity provider returned an ID token with malformed claims.", e);
        }
    }

    private String authorizedEmail(JWTClaimsSet claims) {
        try {
            String email = claims.getStringClaim("email");
            if (email == null || email.isBlank()) {
                email = claims.getStringClaim("preferred_username");
            }
            if (email == null || email.isBlank()) {
                throw new OidcException("The ID token has no 'email' claim, so the identity cannot be matched against the allowlist.");
            }
            String normalized = email.trim().toLowerCase(Locale.ROOT);

            if (configuration.requireVerifiedEmail()) {
                Object verified = claims.getClaim("email_verified");
                if (!Boolean.TRUE.equals(verified) && !"true".equalsIgnoreCase(String.valueOf(verified))) {
                    throw new OidcException("The identity provider did not confirm '%s' as a verified email address.".formatted(normalized));
                }
            }

            boolean allowed = configuration.allowedEmails().contains(normalized)
                || configuration.allowedDomains().stream().anyMatch(domain -> normalized.endsWith("@" + domain));
            if (!allowed) {
                throw new OidcException(
                    "'%s' is not allowed to sign in to this instance. Add it to 'kestra.server.oidc.allowed-emails' or its domain to 'kestra.server.oidc.allowed-domains'."
                        .formatted(normalized)
                );
            }
            return normalized;
        } catch (ParseException e) {
            throw new OidcException("The identity provider returned an ID token with malformed claims.", e);
        }
    }

    private JWK signingKey(SignedJWT jwt, JWSAlgorithm algorithm) {
        String keyId = jwt.getHeader().getKeyID();
        JWK key = findKey(jwks(false), keyId, algorithm);
        if (key == null) {
            // A rotation publishes a new key id before the cache expires.
            key = findKey(jwks(true), keyId, algorithm);
        }
        if (key == null) {
            throw new OidcException("The identity provider publishes no key for the ID token it returned.");
        }
        return key;
    }

    @Nullable
    private static JWK findKey(JWKSet keys, @Nullable String keyId, JWSAlgorithm algorithm) {
        if (keyId != null) {
            return keys.getKeyByKeyId(keyId);
        }
        return keys.getKeys().stream()
            .filter(key -> key.getAlgorithm() == null || algorithm.getName().equals(key.getAlgorithm().getName()))
            .findFirst()
            .orElse(null);
    }

    private JWKSet jwks(boolean refresh) {
        CachedJwks current = this.jwks;
        if (!refresh && current != null && isFresh(current.fetchedAt(), JWKS_MIN_REFRESH)) {
            return current.keys();
        }
        synchronized (this) {
            current = this.jwks;
            // A forced refresh answers an unknown key id, which any caller can send: refetching on every
            // such request would turn the callback into an outbound-request amplifier.
            if (current != null && isFresh(current.fetchedAt(), refresh ? JWKS_REFRESH_THROTTLE : JWKS_MIN_REFRESH)) {
                return current.keys();
            }
            JWKSet keys;
            try {
                keys = JWKSet.parse(JacksonMapper.toMap(getJson(URI.create(discovery().jwksUri()))));
            } catch (ParseException e) {
                throw new OidcException("The identity provider published a key set that cannot be parsed.", e);
            }
            this.jwks = new CachedJwks(keys, Instant.now());
            return keys;
        }
    }

    private Discovery discovery() {
        CachedDiscovery current = this.discovery;
        if (current != null && isFresh(current.fetchedAt(), DISCOVERY_TTL)) {
            return current.discovery();
        }
        synchronized (this) {
            current = this.discovery;
            if (current != null && isFresh(current.fetchedAt(), DISCOVERY_TTL)) {
                return current.discovery();
            }
            URI documentUri = URI.create(normalizeIssuer(configuration.issuer()) + "/.well-known/openid-configuration");
            JsonNode document = getJson(documentUri);
            Discovery discovered = new Discovery(
                requireEndpoint(document, "authorization_endpoint"),
                requireEndpoint(document, "token_endpoint"),
                requireEndpoint(document, "jwks_uri")
            );
            this.discovery = new CachedDiscovery(discovered, Instant.now());
            return discovered;
        }
    }

    private static String requireEndpoint(JsonNode document, String field) {
        String value = document.path(field).asText(null);
        if (value == null || value.isBlank()) {
            throw new OidcException("The discovery document of the identity provider has no '%s'.".formatted(field));
        }
        try {
            URI.create(value);
        } catch (IllegalArgumentException e) {
            throw new OidcException("The discovery document of the identity provider has an invalid '%s'.".formatted(field), e);
        }
        return value;
    }

    private String exchangeCode(String code, String codeVerifier) {
        String form = "grant_type=authorization_code"
            + "&code=" + encode(code)
            + "&redirect_uri=" + encode(redirectUri)
            + "&client_id=" + encode(configuration.clientId())
            + "&code_verifier=" + encode(codeVerifier);
        String credentials = Base64.getEncoder().encodeToString(
            (encode(configuration.clientId()) + ":" + encode(configuration.clientSecret())).getBytes(StandardCharsets.UTF_8)
        );

        JsonNode response = send(URI.create(discovery().tokenEndpoint()), form, "Basic " + credentials);
        String idToken = response.path("id_token").asText(null);
        if (idToken == null || idToken.isBlank()) {
            throw new OidcException("The identity provider did not return an ID token for the authorization code.");
        }
        return idToken;
    }

    private JsonNode getJson(URI uri) {
        return send(uri, null, null);
    }

    private JsonNode send(URI uri, @Nullable String formBody, @Nullable String authorization) {
        java.net.http.HttpRequest.Builder builder = java.net.http.HttpRequest.newBuilder(uri)
            .timeout(HTTP_TIMEOUT)
            .header("Accept", "application/json");
        if (authorization != null) {
            builder.header("Authorization", authorization);
        }
        if (formBody == null) {
            builder.GET();
        } else {
            builder.header("Content-Type", "application/x-www-form-urlencoded")
                .POST(java.net.http.HttpRequest.BodyPublishers.ofString(formBody));
        }

        try {
            HttpResponse<String> response = httpClient.send(builder.build(), HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() < 200 || response.statusCode() >= 300) {
                throw new OidcException("The identity provider answered HTTP %d for '%s'.".formatted(response.statusCode(), uri));
            }
            return JacksonMapper.ofJson().readTree(response.body());
        } catch (IOException e) {
            throw new OidcException("Cannot reach the identity provider at '%s'.".formatted(uri), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new OidcException("The call to the identity provider at '%s' was interrupted.".formatted(uri), e);
        }
    }

    private Cookie cookie(HttpRequest<?> request, String name, String value, Duration maxAge) {
        return Cookie.of(name, value)
            .path("/")
            .httpOnly(true)
            .secure(cookiesConfiguration.isSecure(request))
            .sameSite(SameSite.Lax)
            .maxAge(maxAge.getSeconds());
    }

    // The UI reads this one from JavaScript to know a session exists, as it does after a basic-auth login.
    private Cookie authenticatedFlagCookie(HttpRequest<?> request) {
        return Cookie.of(BasicAuthService.BASIC_AUTH_FLAG_COOKIE_NAME, "true")
            .path("/")
            .httpOnly(false)
            .secure(cookiesConfiguration.isSecure(request))
            .sameSite(SameSite.Lax)
            .maxAge(configuration.sessionTtl().getSeconds());
    }

    private <T> Optional<T> verifiedCookie(HttpRequest<?> request, String name, Class<T> type) {
        return cookieValue(request, name)
            .flatMap(this::verifiedPayload)
            .flatMap(node ->
            {
                try {
                    // A JSON null payload deserializes to null, which must read as no credential rather than throw.
                    return Optional.ofNullable(JacksonMapper.ofJson().treeToValue(node, type));
                } catch (JsonProcessingException | IllegalArgumentException e) {
                    return Optional.empty();
                }
            });
    }

    private static Optional<String> cookieValue(HttpRequest<?> request, String name) {
        String raw = request.getHeaders().get("Cookie");
        if (raw == null) {
            return Optional.empty();
        }
        for (String pair : raw.split(";")) {
            int separator = pair.indexOf('=');
            if (separator > 0 && name.equals(pair.substring(0, separator).trim())) {
                return Optional.of(pair.substring(separator + 1).trim());
            }
        }
        return Optional.empty();
    }

    Optional<JsonNode> verifiedPayload(String token) {
        int separator = token.lastIndexOf('.');
        if (separator <= 0 || separator == token.length() - 1) {
            return Optional.empty();
        }
        String body = token.substring(0, separator);
        if (!AuthUtils.constantTimeEquals(sign(body), token.substring(separator + 1))) {
            return Optional.empty();
        }
        try {
            return Optional.of(JacksonMapper.ofJson().readTree(new String(Base64.getUrlDecoder().decode(body), StandardCharsets.UTF_8)));
        } catch (IllegalArgumentException | IOException e) {
            return Optional.empty();
        }
    }

    String signedPayload(String json) {
        String body = base64Url(json.getBytes(StandardCharsets.UTF_8));
        return body + "." + sign(body);
    }

    private String sign(String body) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(encryptionKey.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return base64Url(mac.doFinal((SIGNATURE_CONTEXT + "|" + body).getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 is required by the JVM specification.", e);
        }
    }

    private static String codeChallenge(String codeVerifier) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(codeVerifier.getBytes(StandardCharsets.UTF_8));
            return base64Url(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required by the JVM specification.", e);
        }
    }

    private static String randomToken() {
        byte[] bytes = new byte[32];
        SECURE_RANDOM.nextBytes(bytes);
        return base64Url(bytes);
    }

    private static String base64Url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String encode(String value) {
        // URLEncoder form-encodes a space as '+', which strict query parsers do not read as a space in the scope.
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }

    private static String toJson(Object value) {
        try {
            return JacksonMapper.ofJson().writeValueAsString(value);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Cannot serialize the OIDC login attempt.", e);
        }
    }

    private static boolean isFresh(Instant fetchedAt, Duration ttl) {
        return Instant.now().isBefore(fetchedAt.plus(ttl));
    }

    private static String normalizeIssuer(@Nullable String issuer) {
        if (issuer == null) {
            return "";
        }
        String normalized = issuer.trim();
        while (normalized.endsWith("/")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        return normalized;
    }

    private static void requireText(@Nullable String value, String message) {
        if (value == null || value.isBlank()) {
            throw new IllegalStateException("OIDC is enabled but " + message);
        }
    }

    private static String resolveRedirectUri(@Nullable String configured, @Nullable String kestraUrl, String contextPath) {
        String resolved;
        if (configured != null && !configured.isBlank()) {
            resolved = configured.trim();
        } else if (kestraUrl != null && !kestraUrl.isBlank()) {
            resolved = normalizeIssuer(kestraUrl) + contextPath + CALLBACK_PATH;
        } else {
            throw new IllegalStateException(
                "OIDC is enabled but the redirect URI is unknown. Set 'kestra.server.oidc.redirect-uri', or 'kestra.url' so it can be derived, to the URL registered at your identity provider."
            );
        }

        URI uri;
        try {
            uri = URI.create(resolved);
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException(
                "OIDC is enabled but the redirect URI '%s' is not a valid URL. Set 'kestra.server.oidc.redirect-uri' to the URL registered at your identity provider.".formatted(resolved),
                e
            );
        }
        if (!uri.isAbsolute() || (!"http".equals(uri.getScheme()) && !"https".equals(uri.getScheme()))) {
            throw new IllegalStateException(
                "OIDC is enabled but the redirect URI '%s' is not an absolute HTTP or HTTPS URL.".formatted(resolved)
            );
        }
        return resolved;
    }

    public record AuthorizationRequest(String location, Cookie stateCookie) {
    }

    public record Session(Cookie cookie, Cookie flagCookie, String redirectPath, String email) {
    }

    public record StatePayload(String state, String nonce, String codeVerifier, String from, long issuedAt) {
    }

    public record SessionPayload(String subject, String email, long issuedAt, long expiresAt) {
    }

    private record Discovery(String authorizationEndpoint, String tokenEndpoint, String jwksUri) {
    }

    private record CachedDiscovery(Discovery discovery, Instant fetchedAt) {
    }

    private record CachedJwks(JWKSet keys, Instant fetchedAt) {
    }

    /**
     * Raised when a login is refused. The message is written for an operator reading the log, never the browser.
     */
    public static class OidcException extends KestraRuntimeException {
        @Serial
        private static final long serialVersionUID = 1L;

        public OidcException(String message) {
            super(message);
        }

        public OidcException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
