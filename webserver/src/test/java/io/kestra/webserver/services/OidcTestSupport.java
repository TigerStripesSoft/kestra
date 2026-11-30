package io.kestra.webserver.services;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import io.kestra.core.encryption.EncryptionConfig;
import io.kestra.core.serializers.JacksonMapper;
import io.kestra.webserver.configuration.CookiesConfiguration;

/**
 * A loopback OpenID Connect provider for the OIDC tests: discovery, JWKS and token endpoints backed by a
 * freshly generated RSA key, with the ID token to hand out set by each test.
 */
public final class OidcTestSupport implements AutoCloseable {
    public static final String CLIENT_ID = "kestra";
    private static final String CLIENT_SECRET = "client-secret";
    private static final String REDIRECT_URI = "https://kestra.example.com/api/v1/oidc/callback";
    private static final String KEY_ID = "test-key";
    private static final String ENCRYPTION_KEY = "test-encryption-secret-key";

    private final HttpServer server;
    private final RSAKey signingKey;
    private final RSASSASigner signer;

    /** The raw ID token the token endpoint answers with; set by each test before completing a login. */
    public volatile String idToken;

    private OidcTestSupport(HttpServer server, RSAKey signingKey, RSASSASigner signer) {
        this.server = server;
        this.signingKey = signingKey;
        this.signer = signer;
    }

    public static OidcTestSupport start() {
        try {
            KeyPair pair = keyPair();
            RSAKey signingKey = new RSAKey.Builder((RSAPublicKey) pair.getPublic())
                .privateKey(pair.getPrivate())
                .keyID(KEY_ID)
                .build();
            RSASSASigner signer = new RSASSASigner(signingKey);

            HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
            OidcTestSupport provider = new OidcTestSupport(server, signingKey, signer);

            server.createContext("/.well-known/openid-configuration", exchange -> respond(exchange, provider.discoveryDocument()));
            server.createContext("/jwks", exchange -> respond(exchange, provider.jwksDocument()));
            server.createContext("/token", exchange ->
            {
                exchange.getRequestBody().readAllBytes();
                respond(exchange, "{\"id_token\":\"%s\",\"token_type\":\"Bearer\"}".formatted(provider.idToken));
            });
            server.start();
            return provider;
        } catch (IOException | JOSEException e) {
            throw new IllegalStateException("Cannot start the test identity provider.", e);
        }
    }

    private static KeyPair keyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("RSA is required by the JVM specification.", e);
        }
    }

    public String base() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    public OidcConfiguration configuration(List<String> allowedEmails, List<String> allowedDomains) {
        return new OidcConfiguration(
            true,
            base(),
            CLIENT_ID,
            CLIENT_SECRET,
            "Authalia",
            List.of("openid", "email"),
            REDIRECT_URI,
            allowedEmails,
            allowedDomains,
            true,
            Duration.ofHours(8),
            List.of("RS256", "ES256")
        );
    }

    public OidcAuthService service(List<String> allowedEmails, List<String> allowedDomains) {
        return new OidcAuthService(
            configuration(allowedEmails, allowedDomains),
            new EncryptionConfig(ENCRYPTION_KEY),
            new CookiesConfiguration(false),
            null,
            null
        );
    }

    public JWTClaimsSet.Builder claims(String nonce) {
        return new JWTClaimsSet.Builder()
            .issuer(base())
            .audience(CLIENT_ID)
            .subject("user-1")
            .claim("email", "admin@acme.com")
            .claim("email_verified", true)
            .claim("nonce", nonce)
            .issueTime(Date.from(Instant.now()))
            .expirationTime(Date.from(Instant.now().plus(Duration.ofMinutes(5))));
    }

    public String sign(JWTClaimsSet claims) {
        try {
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(KEY_ID).build(), claims);
            jwt.sign(signer);
            return jwt.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException("Cannot sign the test ID token.", e);
        }
    }

    public String signWithAnotherKey(JWTClaimsSet claims) {
        try {
            RSASSASigner otherSigner = new RSASSASigner(keyPair().getPrivate());
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(KEY_ID).build(), claims);
            jwt.sign(otherSigner);
            return jwt.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException("Cannot sign the test ID token.", e);
        }
    }

    private String discoveryDocument() {
        String base = base();
        return """
            {"issuer":"%s","authorization_endpoint":"%s/authorize","token_endpoint":"%s/token","jwks_uri":"%s/jwks"}
            """.formatted(base, base, base, base);
    }

    private String jwksDocument() {
        try {
            return JacksonMapper.ofJson().writeValueAsString(new JWKSet(signingKey.toPublicJWK()).toJSONObject());
        } catch (IOException e) {
            throw new IllegalStateException("Cannot serialize the test key set.", e);
        }
    }

    private static void respond(HttpExchange exchange, String json) throws IOException {
        byte[] body = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(200, body.length);
        try (OutputStream output = exchange.getResponseBody()) {
            output.write(body);
        }
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
