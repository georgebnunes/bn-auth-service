package com.github.grglucastr.bnauthservice.util;

import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Jwk;
import io.jsonwebtoken.security.Jwks;
import io.jsonwebtoken.security.SecureDigestAlgorithm;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.Resource;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAKeyGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.List;
import java.util.Map;

/**
 * Holds the asymmetric key pair used to sign (private) and verify (public) JWTs, and exposes the public key as a JWK.
 * Supports RS256 and ES256. When no key locations are configured an ephemeral pair is generated at startup.
 */
@Slf4j
@Component
public class JwtKeyProvider {

    private enum SigningAlgorithm {
        RS256("RSA", Jwts.SIG.RS256, new RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4)),
        ES256("EC", Jwts.SIG.ES256, new ECGenParameterSpec("secp256r1"));

        private final String keyType;
        private final SecureDigestAlgorithm<PrivateKey, PublicKey> signature;
        private final AlgorithmParameterSpec generationSpec;

        SigningAlgorithm(String keyType, SecureDigestAlgorithm<PrivateKey, PublicKey> signature,
                         AlgorithmParameterSpec generationSpec) {
            this.keyType = keyType;
            this.signature = signature;
            this.generationSpec = generationSpec;
        }

        static SigningAlgorithm from(String name) {
            try {
                return valueOf(name);
            } catch (IllegalArgumentException | NullPointerException e) {
                throw new IllegalStateException("Unsupported jwt.algorithm '%s' (use RS256 or ES256)".formatted(name));
            }
        }
    }

    private final SigningAlgorithm algorithm;
    private final PrivateKey privateKey;
    private final PublicKey publicKey;
    private final Jwk<PublicKey> jwk;

    public JwtKeyProvider(@Value("${jwt.algorithm:RS256}") String algorithm,
                          @Value("${jwt.private-key-location:}") Resource privateKeyLocation,
                          @Value("${jwt.public-key-location:}") Resource publicKeyLocation) {

        this.algorithm = SigningAlgorithm.from(algorithm);

        KeyPair keyPair = resolveKeyPair(this.algorithm, privateKeyLocation, publicKeyLocation);
        this.privateKey = keyPair.getPrivate();
        this.publicKey = keyPair.getPublic();

        // kid = RFC 7638 thumbprint, so it is stable for a given public key
        this.jwk = Jwks.builder().key(publicKey).idFromThumbprint().build();
    }

    private static KeyPair resolveKeyPair(SigningAlgorithm algorithm, Resource privateKeyLocation, Resource publicKeyLocation) {
        // Spring binds an empty property value to a null Resource
        if (privateKeyLocation == null && publicKeyLocation == null) {
            log.warn("No JWT signing key configured; generated an ephemeral {} key pair. Tokens will not survive a restart "
                    + "and will not be valid across instances.", algorithm);
            return generateKeyPair(algorithm);
        }
        if (privateKeyLocation == null || publicKeyLocation == null) {
            throw new IllegalStateException("jwt.private-key-location and jwt.public-key-location must be set together");
        }
        requireExists("jwt.private-key-location", privateKeyLocation);
        requireExists("jwt.public-key-location", publicKeyLocation);
        return loadKeyPair(algorithm, privateKeyLocation, publicKeyLocation);
    }

    private static void requireExists(String property, Resource location) {
        if (!location.exists()) {
            throw new IllegalStateException(
                    "%s points to a key that does not exist: %s (use a file: prefix for filesystem paths)"
                            .formatted(property, location.getDescription()));
        }
    }

    private static KeyPair generateKeyPair(SigningAlgorithm algorithm) {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(algorithm.keyType);
            generator.initialize(algorithm.generationSpec);
            return generator.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not generate %s key pair".formatted(algorithm), e);
        }
    }

    private static KeyPair loadKeyPair(SigningAlgorithm algorithm, Resource privateKeyLocation, Resource publicKeyLocation) {
        final KeyPair keyPair;
        try {
            KeyFactory factory = KeyFactory.getInstance(algorithm.keyType);
            keyPair = new KeyPair(
                    factory.generatePublic(new X509EncodedKeySpec(readPem(publicKeyLocation))),
                    factory.generatePrivate(new PKCS8EncodedKeySpec(readPem(privateKeyLocation))));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IllegalStateException("Could not load JWT signing keys as %s keys".formatted(algorithm), e);
        }
        verifyUsable(algorithm, keyPair);
        return keyPair;
    }

    /** Signs and verifies a probe token so a wrong key size/curve or a mismatched pair fails at startup. */
    private static void verifyUsable(SigningAlgorithm algorithm, KeyPair keyPair) {
        try {
            String probe = Jwts.builder().subject("probe").signWith(keyPair.getPrivate(), algorithm.signature).compact();
            Jwts.parser().verifyWith(keyPair.getPublic()).build().parseSignedClaims(probe);
        } catch (JwtException | IllegalArgumentException e) {
            throw new IllegalStateException(
                    "Configured JWT keys are not a valid %s key pair: %s".formatted(algorithm, e.getMessage()), e);
        }
    }

    private static byte[] readPem(Resource resource) {
        try {
            String pem = resource.getContentAsString(StandardCharsets.UTF_8)
                    .replaceAll("-----(BEGIN|END)[A-Z ]+-----", "")
                    .replaceAll("\\s", "");
            return Base64.getDecoder().decode(pem);
        } catch (IOException e) {
            throw new UncheckedIOException("Could not read key " + resource, e);
        }
    }

    public String algorithm() {
        return algorithm.name();
    }

    public SecureDigestAlgorithm<PrivateKey, PublicKey> signatureAlgorithm() {
        return algorithm.signature;
    }

    public PrivateKey privateKey() {
        return privateKey;
    }

    public PublicKey publicKey() {
        return publicKey;
    }

    public String keyId() {
        return jwk.getId();
    }

    /** The JWK Set document (RFC 7517) served at /.well-known/jwks.json. */
    public Map<String, Object> jwks() {
        return Map.of("keys", List.of(jwk));
    }
}
