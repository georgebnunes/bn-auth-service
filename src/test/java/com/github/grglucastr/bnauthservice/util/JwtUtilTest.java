package com.github.grglucastr.bnauthservice.util;

import com.github.grglucastr.bnauthservice.security.AuthUserDetails;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JwtUtilTest {

    private JwtKeyProvider keys;
    private JwtUtil jwtUtil;
    private AuthUserDetails user;

    @BeforeEach
    void setUp() {
        keys = new JwtKeyProvider("RS256", null, null);
        jwtUtil = new JwtUtil(keys, 60_000L, 120_000L, "bn-auth-service", "bn-api");
        user = new AuthUserDetails(UUID.randomUUID(), "admin", "x", true,
                List.of(new SimpleGrantedAuthority("ROLE_USER"), new SimpleGrantedAuthority("ROLE_ADMIN")));
    }

    @Test
    void accessTokenCarriesIssuerAudienceJtiRolesAndUuidSubject() {
        var claims = jwtUtil.extractClaim(jwtUtil.generateAccessToken(user), c -> c);

        assertEquals("bn-auth-service", claims.getIssuer());
        assertEquals(Set.of("bn-api"), claims.getAudience());
        assertEquals(user.getUuid().toString(), claims.getSubject());
        assertEquals("access", claims.get("type"));
        assertNotNull(claims.getId());
        assertEquals(Set.of("USER", "ADMIN"), Set.copyOf(claims.get("roles", List.class)));
    }

    @Test
    void jtiIsUniquePerToken() {
        var first = jwtUtil.extractClaim(jwtUtil.generateAccessToken(user), c -> c.getId());
        var second = jwtUtil.extractClaim(jwtUtil.generateAccessToken(user), c -> c.getId());

        assertNotEquals(first, second);
        UUID.fromString(first);
    }

    @Test
    void refreshTokenHasTheSameIdentityClaimsButNoRoles() {
        var claims = jwtUtil.extractClaim(jwtUtil.generateRefreshToken(user), c -> c);

        assertEquals("refresh", claims.get("type"));
        assertEquals(user.getUuid().toString(), claims.getSubject());
        assertEquals("bn-auth-service", claims.getIssuer());
        assertEquals(Set.of("bn-api"), claims.getAudience());
        assertNotNull(claims.getId());
        assertNull(claims.get("roles"));
    }

    @Test
    void extractUserIdReturnsTheSubjectAsUuid() {
        assertEquals(user.getUuid(), jwtUtil.extractUserId(jwtUtil.generateAccessToken(user)));
    }

    @Test
    void validatesOnlyForTheSameUser() {
        String token = jwtUtil.generateAccessToken(user);
        var other = new AuthUserDetails(UUID.randomUUID(), "admin", "x", true, List.of());

        assertTrue(jwtUtil.validateToken(token, user));
        assertFalse(jwtUtil.validateToken(token, other));
    }

    @Test
    void refreshTokenIsRejectedAsAnAccessToken() {
        String refreshToken = jwtUtil.generateRefreshToken(user);

        assertFalse(jwtUtil.validateToken(refreshToken, user));
    }

    @Test
    void accessTokenOfADisabledUserIsRejected() {
        String token = jwtUtil.generateAccessToken(user);

        // The filter loads the user from the database on every request, so this is how a disabled account looks
        var disabledUser = new AuthUserDetails(user.getUuid(), "admin", "x", false, List.of());

        assertTrue(jwtUtil.validateToken(token, user));
        assertFalse(jwtUtil.validateToken(token, disabledUser));
    }

    @Test
    void rejectsTokenFromAnotherIssuer() {
        String token = new JwtUtil(keys, 60_000L, 60_000L, "someone-else", "bn-api").generateAccessToken(user);

        assertThrows(JwtException.class, () -> jwtUtil.extractUserId(token));
    }

    @Test
    void rejectsTokenForAnotherAudience() {
        String token = new JwtUtil(keys, 60_000L, 60_000L, "bn-auth-service", "other-api").generateAccessToken(user);

        assertThrows(JwtException.class, () -> jwtUtil.extractUserId(token));
    }

    @Test
    void rejectsTokenSignedWithAnotherKey() {
        String token = new JwtUtil(new JwtKeyProvider("RS256", null, null), 60_000L, 60_000L, "bn-auth-service", "bn-api")
                .generateAccessToken(user);

        assertThrows(JwtException.class, () -> jwtUtil.extractUserId(token));
    }

    @Test
    void rejectsExpiredToken() {
        String token = new JwtUtil(keys, -1_000L, 60_000L, "bn-auth-service", "bn-api").generateAccessToken(user);

        assertThrows(JwtException.class, () -> jwtUtil.extractUserId(token));
    }

    @Test
    void headerCarriesKeyIdAndAlgorithm() {
        var header = Jwts.parser().verifyWith(keys.publicKey()).build()
                .parseSignedClaims(jwtUtil.generateAccessToken(user)).getHeader();

        assertEquals(keys.keyId(), header.getKeyId());
        assertEquals("RS256", header.getAlgorithm());
    }
}
