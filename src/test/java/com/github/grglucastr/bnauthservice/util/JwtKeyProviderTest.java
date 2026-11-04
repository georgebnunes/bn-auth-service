package com.github.grglucastr.bnauthservice.util;

import io.jsonwebtoken.Jwts;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.core.io.AbstractResource;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.core.io.Resource;
import org.springframework.security.core.userdetails.User;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JwtKeyProviderTest {

    private static final Resource MISSING = new ByteArrayResource(new byte[0], "missing-key") {
        @Override
        public boolean exists() {
            return false;
        }
    };

    @ParameterizedTest
    @ValueSource(strings = {"RS256", "ES256"})
    void signsWithConfiguredAlgorithmAndPublishesMatchingJwk(String alg) {
        var provider = new JwtKeyProvider(alg, null, null);
        var jwtUtil = new JwtUtil(provider);
        ReflectionTestUtils.setField(jwtUtil, "accessTokenExpiration", 60_000L);
        var user = new User("john", "x", List.of());

        String token = jwtUtil.generateAccessToken(user);

        var jws = Jwts.parser().verifyWith(provider.publicKey()).build().parseSignedClaims(token);
        assertEquals(alg, jws.getHeader().getAlgorithm());
        assertEquals(provider.keyId(), jws.getHeader().getKeyId());
        assertTrue(jwtUtil.validateToken(token, user));

        var keys = jwks(provider);
        assertEquals(1, keys.size());
        assertEquals(alg.equals("RS256") ? "RSA" : "EC", keys.getFirst().get("kty"));
        assertEquals(provider.keyId(), keys.getFirst().get("kid"));
        assertFalse(keys.getFirst().containsKey("d"));
        assertFalse(keys.getFirst().containsKey("p"));
    }

    @Test
    void reportsAlgorithmAndSignatureAlgorithm() {
        var rs = new JwtKeyProvider("RS256", null, null);
        var es = new JwtKeyProvider("ES256", null, null);

        assertEquals("RS256", rs.algorithm());
        assertEquals("RS256", rs.signatureAlgorithm().getId());
        assertEquals("ES256", es.algorithm());
        assertEquals("ES256", es.signatureAlgorithm().getId());
    }

    @Test
    void generatesEphemeralKeysWhenLocationsAreNull() {
        assertEquals("RS256", new JwtKeyProvider("RS256", null, null).algorithm());
    }

    @Test
    void ephemeralKeysDifferBetweenInstances() {
        var first = new JwtKeyProvider("ES256", null, null);
        var second = new JwtKeyProvider("ES256", null, null);

        assertNotEquals(first.keyId(), second.keyId());
    }

    @ParameterizedTest
    @ValueSource(strings = {"RS256", "ES256"})
    void loadsConfiguredPemKeys(String alg) throws Exception {
        KeyPair pair = generate(alg);

        var provider = new JwtKeyProvider(alg, pem("PRIVATE KEY", pair.getPrivate().getEncoded()),
                pem("PUBLIC KEY", pair.getPublic().getEncoded()));

        assertArrayEquals(pair.getPrivate().getEncoded(), provider.privateKey().getEncoded());
        assertArrayEquals(pair.getPublic().getEncoded(), provider.publicKey().getEncoded());
    }

    @Test
    void keyIdIsStableForTheSameKeyPair() throws Exception {
        KeyPair pair = generate("RS256");
        Resource priv = pem("PRIVATE KEY", pair.getPrivate().getEncoded());
        Resource pub = pem("PUBLIC KEY", pair.getPublic().getEncoded());

        assertEquals(new JwtKeyProvider("RS256", priv, pub).keyId(), new JwtKeyProvider("RS256", priv, pub).keyId());
    }

    @Test
    void acceptsPemWithoutHeaders() throws Exception {
        KeyPair pair = generate("ES256");
        Resource priv = raw(Base64.getEncoder().encodeToString(pair.getPrivate().getEncoded()));
        Resource pub = raw(Base64.getEncoder().encodeToString(pair.getPublic().getEncoded()));

        var provider = new JwtKeyProvider("ES256", priv, pub);

        assertArrayEquals(pair.getPublic().getEncoded(), provider.publicKey().getEncoded());
    }

    @Test
    void rejectsConfiguredPrivateKeyThatDoesNotExist() throws Exception {
        KeyPair pair = generate("RS256");

        var e = assertThrows(IllegalStateException.class,
                () -> new JwtKeyProvider("RS256", MISSING, pem("PUBLIC KEY", pair.getPublic().getEncoded())));

        assertTrue(e.getMessage().contains("jwt.private-key-location"));
        assertTrue(e.getMessage().contains("missing-key"));
    }

    @Test
    void rejectsConfiguredPublicKeyThatDoesNotExist() throws Exception {
        KeyPair pair = generate("RS256");

        var e = assertThrows(IllegalStateException.class,
                () -> new JwtKeyProvider("RS256", pem("PRIVATE KEY", pair.getPrivate().getEncoded()), MISSING));

        assertTrue(e.getMessage().contains("jwt.public-key-location"));
    }

    @Test
    void rejectsUnsupportedAlgorithm() {
        var e = assertThrows(IllegalStateException.class, () -> new JwtKeyProvider("HS256", null, null));

        assertTrue(e.getMessage().contains("HS256"));
    }

    @Test
    void rejectsNullAlgorithm() {
        assertThrows(IllegalStateException.class, () -> new JwtKeyProvider(null, null, null));
    }

    @Test
    void rejectsOnlyPrivateKeyConfigured() throws Exception {
        KeyPair pair = generate("RS256");

        var e = assertThrows(IllegalStateException.class,
                () -> new JwtKeyProvider("RS256", pem("PRIVATE KEY", pair.getPrivate().getEncoded()), null));

        assertTrue(e.getMessage().contains("must be set together"));
    }

    @Test
    void rejectsOnlyPublicKeyConfigured() throws Exception {
        KeyPair pair = generate("RS256");

        var e = assertThrows(IllegalStateException.class,
                () -> new JwtKeyProvider("RS256", null, pem("PUBLIC KEY", pair.getPublic().getEncoded())));

        assertTrue(e.getMessage().contains("must be set together"));
    }

    @Test
    void rejectsKeysOfTheWrongType() throws Exception {
        KeyPair rsa = generate("RS256");

        assertThrows(IllegalStateException.class, () -> new JwtKeyProvider("ES256",
                pem("PRIVATE KEY", rsa.getPrivate().getEncoded()), pem("PUBLIC KEY", rsa.getPublic().getEncoded())));
    }

    @Test
    void rejectsEcKeysOnTheWrongCurve() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp384r1"));
        KeyPair p384 = generator.generateKeyPair();

        var e = assertThrows(IllegalStateException.class, () -> new JwtKeyProvider("ES256",
                pem("PRIVATE KEY", p384.getPrivate().getEncoded()), pem("PUBLIC KEY", p384.getPublic().getEncoded())));

        assertTrue(e.getMessage().contains("not a valid ES256 key pair"));
    }

    @Test
    void rejectsPrivateAndPublicKeysThatDoNotMatch() throws Exception {
        KeyPair one = generate("RS256");
        KeyPair other = generate("RS256");

        var e = assertThrows(IllegalStateException.class, () -> new JwtKeyProvider("RS256",
                pem("PRIVATE KEY", one.getPrivate().getEncoded()), pem("PUBLIC KEY", other.getPublic().getEncoded())));

        assertTrue(e.getMessage().contains("not a valid RS256 key pair"));
    }

    @Test
    void rejectsMalformedKeyContent() {
        assertThrows(IllegalStateException.class, () -> new JwtKeyProvider("RS256", raw("AAAA"), raw("AAAA")));
    }

    @Test
    void rejectsNonBase64KeyContent() {
        assertThrows(IllegalStateException.class, () -> new JwtKeyProvider("RS256", raw("!!not base64!!"), raw("!!not base64!!")));
    }

    @Test
    void reportsUnreadableKeyFiles() {
        Resource unreadable = new AbstractResource() {
            @Override
            public String getDescription() {
                return "unreadable";
            }

            @Override
            public boolean exists() {
                return true;
            }

            @Override
            public InputStream getInputStream() throws IOException {
                throw new IOException("boom");
            }
        };

        assertThrows(UncheckedIOException.class, () -> new JwtKeyProvider("RS256", unreadable, unreadable));
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> jwks(JwtKeyProvider provider) {
        return (List<Map<String, Object>>) provider.jwks().get("keys");
    }

    private static KeyPair generate(String alg) throws GeneralSecurityException {
        boolean rsa = alg.equals("RS256");
        KeyPairGenerator generator = KeyPairGenerator.getInstance(rsa ? "RSA" : "EC");
        if (rsa) {
            generator.initialize(2048);
        } else {
            generator.initialize(new ECGenParameterSpec("secp256r1"));
        }
        return generator.generateKeyPair();
    }

    private static Resource pem(String label, byte[] der) {
        String body = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.UTF_8)).encodeToString(der);
        return raw("-----BEGIN %s-----\n%s\n-----END %s-----\n".formatted(label, body, label));
    }

    private static Resource raw(String content) {
        return new ByteArrayResource(content.getBytes(StandardCharsets.UTF_8));
    }
}
