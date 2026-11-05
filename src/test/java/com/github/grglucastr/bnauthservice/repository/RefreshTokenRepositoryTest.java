package com.github.grglucastr.bnauthservice.repository;

import com.github.grglucastr.bnauthservice.entity.RefreshToken;
import com.github.grglucastr.bnauthservice.entity.User;
import com.github.grglucastr.bnauthservice.security.AuthUserDetails;
import com.github.grglucastr.bnauthservice.util.JwtKeyProvider;
import com.github.grglucastr.bnauthservice.util.JwtUtil;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.time.LocalDateTime;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DataJpaTest
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Testcontainers
class RefreshTokenRepositoryTest {

    @Container
    @ServiceConnection
    static PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:18.1");

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private UserRepository userRepository;

    @Test
    void persistsAnRs256RefreshTokenLongerThan255Characters() {
        String token = rs256RefreshToken();
        assertTrue(token.length() > 255, "RS256 JWTs are expected to exceed the old varchar(255) limit");

        User user = userRepository.save(User.builder()
                .username("bob").password("pass123").email("bob@example.com").build());

        refreshTokenRepository.saveAndFlush(RefreshToken.builder()
                .token(token)
                .user(user)
                .expiresAt(LocalDateTime.now().plusDays(7))
                .build());

        assertEquals(token, refreshTokenRepository.findByToken(token).orElseThrow().getToken());
    }

    private static String rs256RefreshToken() {
        var jwtUtil = new JwtUtil(new JwtKeyProvider("RS256", null, null), 60_000L, 60_000L, "bn-auth-service", "bn-api");
        return jwtUtil.generateRefreshToken(
                new AuthUserDetails(UUID.randomUUID(), "bob", "x", true, List.of()));
    }
}
