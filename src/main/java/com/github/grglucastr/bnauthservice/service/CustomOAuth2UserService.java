package com.github.grglucastr.bnauthservice.service;

import com.github.grglucastr.bnauthservice.entity.OAuth2Provider;
import com.github.grglucastr.bnauthservice.entity.User;
import com.github.grglucastr.bnauthservice.repository.OAuth2ProviderRepository;
import com.github.grglucastr.bnauthservice.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Map;
import java.util.Set;
import java.util.UUID;

@Slf4j
@Service
@RequiredArgsConstructor
public class CustomOAuth2UserService extends DefaultOAuth2UserService {

    private static final String GOOGLE = "google";
    // Length of the users.username column
    private static final int MAX_USERNAME_LENGTH = 50;
    private static final int USERNAME_SUFFIX_LENGTH = 8;

    private final UserRepository userRepository;
    private final OAuth2ProviderRepository oAuth2ProviderRepository;
    private final PasswordEncoder passwordEncoder;

    @Override
    @Transactional
    public OAuth2User loadUser(OAuth2UserRequest userRequest) throws OAuth2AuthenticationException {

        OAuth2User oAuth2User = super.loadUser(userRequest);

        // Get provider name
        String provider = userRequest.getClientRegistration().getRegistrationId();

        // Extract user info from OAuth2User
        Map<String, Object> attributes = oAuth2User.getAttributes();

        // Process the OAuth2 user
        processOAuth2User(provider, attributes);

        return oAuth2User;
    }

    /**
     * Decides which account a Google sign-in gets into, linking or creating one the first time.
     * Package-visible so these rules can be tested without calling Google.
     */
    @Transactional
    void processOAuth2User(String provider, Map<String, Object> attributes) {

        if (!GOOGLE.equals(provider)) {
            log.error("Unsupported OAuth2 provider {}", provider);
            throw rejection("unsupported_provider", "Unsupported OAuth2 provider");
        }

        // Accounts are matched by e-mail, so Google must have verified it
        if (!Boolean.TRUE.equals(attributes.get("email_verified"))) {
            throw rejection("email_not_verified", "Google has not verified this e-mail address");
        }

        String providerUserId = (String) attributes.get("sub");
        String email = (String) attributes.get("email");

        log.info("OAuth2 login attempt - Provider: {}, Email: {}", provider, email);

        OAuth2Provider oauth2Provider = oAuth2ProviderRepository
                .findByProviderAndProviderUserId(provider, providerUserId)
                .orElseGet(() -> createLink(providerUserId, email, attributes));

        log.info("OAuth2 user processed: {}", oauth2Provider.getUser().getUsername());
    }

    private OAuth2Provider createLink(String providerUserId, String email, Map<String, Object> attributes) {
        String name = (String) attributes.get("name");

        User user = userRepository.findByEmail(email)
                .map(this::prepareForLinking)
                .orElseGet(() -> createUser(email, name));

        OAuth2Provider oAuth2Provider = OAuth2Provider.builder()
                .user(user)
                .provider(GOOGLE)
                .providerUserId(providerUserId)
                .providerEmail(email)
                .providerName(name)
                .providerPicture((String) attributes.get("picture"))
                .build();

        return oAuth2ProviderRepository.save(oAuth2Provider);
    }

    private User prepareForLinking(User user) {
        if (oAuth2ProviderRepository.existsByUserAndProvider(user, GOOGLE)) {
            throw rejection("account_already_linked", "This account is already linked to another Google account");
        }

        // A disabled account never verified its e-mail, so whoever registered it may not own the address.
        // Their password must stop working before the real owner gets in.
        if (!Boolean.TRUE.equals(user.getEnabled())) {
            user.setPassword(randomPassword());
            user.setEnabled(true);
            log.warn("Enabled never-verified account through Google sign-in: {}", user.getUsername());
            return userRepository.save(user);
        }

        return user;
    }

    private User createUser(String email, String name) {
        String username = generateUsername(email, name);
        log.info("Creating new user for OAuth2: {}", username);

        return userRepository.save(User.builder()
                .username(username)
                .email(email)
                .password(randomPassword())
                .roles(Set.of("USER"))
                .enabled(true)
                .build());
    }

    // Nobody knows this password. The owner can set one through the password reset flow.
    private String randomPassword() {
        return passwordEncoder.encode(UUID.randomUUID().toString());
    }

    private String generateUsername(String email, String name) {
        String baseUsername = truncate(email.split("@")[0], MAX_USERNAME_LENGTH);

        if (!userRepository.existsByUsername(baseUsername)) {
            return baseUsername;
        }

        // Try name-based username
        if (name != null && !name.isBlank()) {
            String nameUsername = truncate(name.toLowerCase().replaceAll("\\s+", ""), MAX_USERNAME_LENGTH);
            if (!userRepository.existsByUsername(nameUsername)) {
                return nameUsername;
            }
        }

        // Generate random username, leaving room for the separator and the suffix
        String prefix = truncate(baseUsername, MAX_USERNAME_LENGTH - USERNAME_SUFFIX_LENGTH - 1);
        String randomUsername;
        do {
            randomUsername = prefix + "_" + UUID.randomUUID().toString().substring(0, USERNAME_SUFFIX_LENGTH);
        } while (userRepository.existsByUsername(randomUsername));

        return randomUsername;
    }

    private static String truncate(String value, int maxLength) {
        return value.substring(0, Math.min(value.length(), maxLength));
    }

    private static OAuth2AuthenticationException rejection(String errorCode, String message) {
        return new OAuth2AuthenticationException(new OAuth2Error(errorCode, message, null), message);
    }

}
