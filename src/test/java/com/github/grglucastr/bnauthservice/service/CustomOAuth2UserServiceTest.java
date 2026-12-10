package com.github.grglucastr.bnauthservice.service;

import com.github.grglucastr.bnauthservice.entity.OAuth2Provider;
import com.github.grglucastr.bnauthservice.entity.User;
import com.github.grglucastr.bnauthservice.repository.OAuth2ProviderRepository;
import com.github.grglucastr.bnauthservice.repository.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

// Every test uses its own e-mail addresses and Google ids, so the tests do not depend on each other
@SpringBootTest
@Testcontainers
class CustomOAuth2UserServiceTest {

    @Container
    @ServiceConnection
    static PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:18.1");

    @Container
    @ServiceConnection(name = "redis")
    static GenericContainer<?> redis = new GenericContainer<>("redis:8.2.4").withExposedPorts(6379);

    private final CustomOAuth2UserService oAuth2UserService;
    private final UserRepository userRepository;
    private final OAuth2ProviderRepository oAuth2ProviderRepository;
    private final PasswordEncoder passwordEncoder;

    @Autowired
    CustomOAuth2UserServiceTest(CustomOAuth2UserService oAuth2UserService,
                                UserRepository userRepository,
                                OAuth2ProviderRepository oAuth2ProviderRepository,
                                PasswordEncoder passwordEncoder) {
        this.oAuth2UserService = oAuth2UserService;
        this.userRepository = userRepository;
        this.oAuth2ProviderRepository = oAuth2ProviderRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Test
    void anEmailGoogleHasNotVerifiedIsRejectedAndNothingIsSaved() {
        long usersBefore = userRepository.count();
        long linksBefore = oAuth2ProviderRepository.count();
        Map<String, Object> attributes = Map.of(
                "sub", "unverified-sub",
                "email", "unverified@example.com",
                "email_verified", false);

        var rejection = assertThrows(OAuth2AuthenticationException.class,
                () -> oAuth2UserService.processOAuth2User("google", attributes));

        assertEquals("email_not_verified", rejection.getError().getErrorCode());
        assertEquals(usersBefore, userRepository.count());
        assertEquals(linksBefore, oAuth2ProviderRepository.count());
    }

    @Test
    void aMissingEmailVerifiedFlagIsRejectedAndNothingIsSaved() {
        long usersBefore = userRepository.count();
        long linksBefore = oAuth2ProviderRepository.count();
        Map<String, Object> attributes = Map.of(
                "sub", "no-flag-sub",
                "email", "noflag@example.com");

        var rejection = assertThrows(OAuth2AuthenticationException.class,
                () -> oAuth2UserService.processOAuth2User("google", attributes));

        assertEquals("email_not_verified", rejection.getError().getErrorCode());
        assertEquals(usersBefore, userRepository.count());
        assertEquals(linksBefore, oAuth2ProviderRepository.count());
    }

    @Test
    void anUnknownEmailCreatesAnEnabledUserAndLinksIt() {
        Map<String, Object> attributes = Map.of(
                "sub", "newcomer-sub",
                "email", "newcomer@example.com",
                "email_verified", true,
                "name", "New Comer");

        oAuth2UserService.processOAuth2User("google", attributes);

        User user = userRepository.findByEmail("newcomer@example.com").orElseThrow();
        assertEquals("newcomer", user.getUsername());
        assertTrue(user.getEnabled());
        assertEquals(Set.of("USER"), user.getRoles());
        assertEquals(List.of("newcomer-sub"), oAuth2ProviderRepository.findByUser(user).stream()
                .map(OAuth2Provider::getProviderUserId).toList());
    }

    @Test
    void aVerifiedAccountIsLinkedAndKeepsItsPassword() {
        User existing = userRepository.save(User.builder()
                .username("verified")
                .email("verified@example.com")
                .password(passwordEncoder.encode("my-password"))
                .roles(Set.of("USER"))
                .enabled(true)
                .build());
        Map<String, Object> attributes = Map.of(
                "sub", "verified-sub",
                "email", "verified@example.com",
                "email_verified", true);

        oAuth2UserService.processOAuth2User("google", attributes);

        User user = userRepository.findByEmail("verified@example.com").orElseThrow();
        assertEquals(existing.getId(), user.getId());
        assertTrue(passwordEncoder.matches("my-password", user.getPassword()));
        assertEquals(1, oAuth2ProviderRepository.findByUser(user).size());
    }

    @Test
    void aNeverVerifiedAccountGetsANewPasswordAndIsEnabled() {
        // Someone registered with an e-mail that is not theirs and could never verify it
        userRepository.save(User.builder()
                .username("squatted")
                .email("owner@example.com")
                .password(passwordEncoder.encode("squatters-password"))
                .roles(Set.of("USER"))
                .enabled(false)
                .build());
        Map<String, Object> attributes = Map.of(
                "sub", "owner-sub",
                "email", "owner@example.com",
                "email_verified", true);

        oAuth2UserService.processOAuth2User("google", attributes);

        User user = userRepository.findByEmail("owner@example.com").orElseThrow();
        assertTrue(user.getEnabled());
        assertFalse(passwordEncoder.matches("squatters-password", user.getPassword()));
        assertEquals(1, oAuth2ProviderRepository.findByUser(user).size());
    }

    @Test
    void someoneWhoSignedUpWithGoogleCanSignInWithGoogleAgain() {
        Map<String, Object> attributes = Map.of(
                "sub", "comeback-sub",
                "email", "comeback@example.com",
                "email_verified", true,
                "name", "Come Back");

        // First visit: the account is created
        oAuth2UserService.processOAuth2User("google", attributes);
        User created = userRepository.findByEmail("comeback@example.com").orElseThrow();

        // Second visit with the same Google account: accepted, and it is the same user
        oAuth2UserService.processOAuth2User("google", attributes);

        User user = userRepository.findByEmail("comeback@example.com").orElseThrow();
        assertEquals(created.getId(), user.getId());
        assertEquals(created.getPassword(), user.getPassword());
        assertEquals(1, oAuth2ProviderRepository.findByUser(user).size());
    }

    @Test
    void anAlreadyLinkedGoogleIdentityKeepsTheSameUserAndAddsNoRow() {
        Map<String, Object> firstLogin = Map.of(
                "sub", "returning-sub",
                "email", "returning@example.com",
                "email_verified", true);
        oAuth2UserService.processOAuth2User("google", firstLogin);
        long usersBefore = userRepository.count();
        long linksBefore = oAuth2ProviderRepository.count();

        // Same Google account, which has changed its e-mail since
        Map<String, Object> secondLogin = Map.of(
                "sub", "returning-sub",
                "email", "returning-new@example.com",
                "email_verified", true);
        oAuth2UserService.processOAuth2User("google", secondLogin);

        assertEquals(usersBefore, userRepository.count());
        assertEquals(linksBefore, oAuth2ProviderRepository.count());
    }

    @Test
    void aSecondGoogleIdentityForTheSameUserIsRejected() {
        Map<String, Object> firstIdentity = Map.of(
                "sub", "first-sub",
                "email", "shared@example.com",
                "email_verified", true);
        oAuth2UserService.processOAuth2User("google", firstIdentity);

        Map<String, Object> secondIdentity = Map.of(
                "sub", "second-sub",
                "email", "shared@example.com",
                "email_verified", true);
        var rejection = assertThrows(OAuth2AuthenticationException.class,
                () -> oAuth2UserService.processOAuth2User("google", secondIdentity));

        assertEquals("account_already_linked", rejection.getError().getErrorCode());
        assertTrue(oAuth2ProviderRepository.findByProviderAndProviderUserId("google", "second-sub").isEmpty());
    }

    @Test
    void usernamesStayWithin50CharactersIncludingTheSuffix() {
        // Three accounts with the same long e-mail name and display name: the first takes the e-mail name, the second
        // the display name, and the third needs a random suffix
        String longEmailName = "a".repeat(60);
        String longDisplayName = "b".repeat(60);

        oAuth2UserService.processOAuth2User("google", Map.of(
                "sub", "long-sub-1",
                "email", longEmailName + "@one.example.com",
                "email_verified", true,
                "name", longDisplayName));
        oAuth2UserService.processOAuth2User("google", Map.of(
                "sub", "long-sub-2",
                "email", longEmailName + "@two.example.com",
                "email_verified", true,
                "name", longDisplayName));
        oAuth2UserService.processOAuth2User("google", Map.of(
                "sub", "long-sub-3",
                "email", longEmailName + "@three.example.com",
                "email_verified", true,
                "name", longDisplayName));

        String first = userRepository.findByEmail(longEmailName + "@one.example.com").orElseThrow().getUsername();
        String second = userRepository.findByEmail(longEmailName + "@two.example.com").orElseThrow().getUsername();
        String third = userRepository.findByEmail(longEmailName + "@three.example.com").orElseThrow().getUsername();
        assertEquals("a".repeat(50), first);
        assertEquals("b".repeat(50), second);
        assertEquals(50, third.length());
        assertTrue(third.startsWith("a".repeat(41) + "_"));
    }

    @Test
    void providersOtherThanGoogleAreRejected() {
        long usersBefore = userRepository.count();
        Map<String, Object> attributes = Map.of(
                "id", 42,
                "email", "octocat@example.com",
                "email_verified", true);

        var rejection = assertThrows(OAuth2AuthenticationException.class,
                () -> oAuth2UserService.processOAuth2User("github", attributes));

        assertEquals("unsupported_provider", rejection.getError().getErrorCode());
        assertEquals(usersBefore, userRepository.count());
    }
}
