package com.github.grglucastr.bnauthservice.util;

import com.github.grglucastr.bnauthservice.security.AuthUserDetails;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.stereotype.Component;

import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.function.Function;

@Component
public class JwtUtil {

    private static final String ROLE_PREFIX = "ROLE_";
    private static final String ACCESS_TOKEN_TYPE = "access";

    private final JwtKeyProvider keyProvider;
    private final long accessTokenExpiration;
    private final long refreshTokenExpiration;
    private final String issuer;
    private final String audience;

    public JwtUtil(JwtKeyProvider keyProvider,
                   @Value("${jwt.access-token-expiration}") long accessTokenExpiration,
                   @Value("${jwt.refresh-token-expiration}") long refreshTokenExpiration,
                   @Value("${jwt.issuer}") String issuer,
                   @Value("${jwt.audience}") String audience) {
        this.keyProvider = keyProvider;
        this.accessTokenExpiration = accessTokenExpiration;
        this.refreshTokenExpiration = refreshTokenExpiration;
        this.issuer = issuer;
        this.audience = audience;
    }

    public UUID extractUserId(String token) {
        return UUID.fromString(extractClaim(token, Claims::getSubject));
    }

    public Date extractExpiration(String token) {
        return extractClaim(token, Claims::getExpiration);
    }

    public <T> T extractClaim(String token, Function<Claims, T> claimsResolver) {
        final Claims claims = extractAllClaims(token);
        return claimsResolver.apply(claims);
    }

    private Claims extractAllClaims(String token) {
        return Jwts.parser()
                .verifyWith(keyProvider.publicKey())
                .requireIssuer(issuer)
                .requireAudience(audience)
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    private Boolean isTokenExpired(String token) {
        return extractExpiration(token).before(new Date());
    }

    public String generateAccessToken(AuthUserDetails user) {
        List<String> roles = user.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .map(authority -> authority.startsWith(ROLE_PREFIX) ? authority.substring(ROLE_PREFIX.length()) : authority)
                .toList();

        return Jwts.builder()
                .claim("type", ACCESS_TOKEN_TYPE)
                .claim("roles", roles)
                .subject(user.getUuid().toString())
                .id(UUID.randomUUID().toString())
                .issuer(issuer)
                .audience().add(audience).and()
                .issuedAt(new Date())
                .expiration(new Date(System.currentTimeMillis() + accessTokenExpiration))
                .header().keyId(keyProvider.keyId()).and()
                .signWith(keyProvider.privateKey(), keyProvider.signatureAlgorithm())
                .compact();
    }

    /** Refresh tokens carry no roles: authorization is always resolved fresh when the access token is renewed. */
    public String generateRefreshToken(AuthUserDetails user) {
        return Jwts.builder()
                .claim("type", "refresh")
                .subject(user.getUuid().toString())
                .id(UUID.randomUUID().toString())
                .issuer(issuer)
                .audience().add(audience).and()
                .issuedAt(new Date())
                .expiration(new Date(System.currentTimeMillis() + refreshTokenExpiration))
                .header().keyId(keyProvider.keyId()).and()
                .signWith(keyProvider.privateKey(), keyProvider.signatureAlgorithm())
                .compact();
    }

    /**
     * Valid only if this is an access token (a refresh token must not work as a Bearer token) that belongs to the
     * given, still enabled user and has not expired.
     */
    public Boolean validateToken(String token, AuthUserDetails user) {
        return ACCESS_TOKEN_TYPE.equals(extractClaim(token, claims -> claims.get("type")))
                && extractUserId(token).equals(user.getUuid())
                && !isTokenExpired(token)
                && user.isEnabled();
    }

}
