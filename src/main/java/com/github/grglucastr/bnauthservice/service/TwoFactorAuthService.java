package com.github.grglucastr.bnauthservice.service;

import com.github.grglucastr.bnauthservice.entity.TwoFactorAuth;
import com.github.grglucastr.bnauthservice.entity.User;
import com.github.grglucastr.bnauthservice.repository.TwoFactorAuthRepository;
import com.github.grglucastr.bnauthservice.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Objects;
import java.util.Optional;

@Slf4j
@Service
@RequiredArgsConstructor
public class TwoFactorAuthService {

    private final TwoFactorAuthRepository twoFactorRepository;
    private final UserRepository userRepository;
    private final EmailService emailService;

    private static final int OTP_EXPIRATION_MINUTES = 5;
    private static final int MAX_OTP_ATTEMPTS = 5;

    //Check if user has 2FA enabled
    public boolean is2FAEnabled(String username) {
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new UsernameNotFoundException("User not found"));

        return twoFactorRepository.findByUser(user)
                .map(TwoFactorAuth::getEnabled)
                .orElse(false);
    }

    /**
     * Starts the second step of a login: issues a code and resets the attempt count.
     * Call it only after the first factor (the password) has been checked.
     */
    @Transactional
    public void startChallenge(String username) {
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new UsernameNotFoundException("User not found"));

        TwoFactorAuth twoFactorAuth = twoFactorRepository.findWithLockByUser(user)
                .orElseThrow(() -> new IllegalStateException("2FA not configured for user"));

        twoFactorAuth.setOtpAttempts(0);
        issueCode(twoFactorAuth);
    }

    /**
     * Replaces the code of a pending challenge. Does nothing if there is none, and keeps the attempt count.
     * This is reachable without authentication, so it must never start a challenge or enable 2FA.
     */
    @Transactional
    public void resendCode(String username) {
        findActiveForUpdate(username)
                .filter(TwoFactorAuth::hasPendingOtp)
                .ifPresent(this::issueCode);
    }

    // Verify OTP code
    @Transactional
    public boolean verifyOTP(String username, String otpCode) {
        TwoFactorAuth twoFactorAuth = findActiveForUpdate(username)
                .filter(TwoFactorAuth::hasPendingOtp)
                .orElse(null);

        if (twoFactorAuth == null) {
            log.error("No pending OTP for user: {}", username);
            return false;
        }

        if (twoFactorAuth.isOtpValid(otpCode)) {
            // Mark OTP as verified
            twoFactorAuth.setOtpVerified(true);
            twoFactorRepository.save(twoFactorAuth);

            log.info("OTP verified successfully for user: {}", username);
            return true;
        }

        registerFailedAttempt(twoFactorAuth);
        log.error("Invalid OTP for user: {}", username);
        return false;
    }

    // Enable or disable 2FA for user
    @Transactional
    public void toggle2FA(String username, boolean enable) {
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new UsernameNotFoundException("User not found"));

        TwoFactorAuth twoFactorAuth = twoFactorRepository.findWithLockByUser(user)
                .orElse(TwoFactorAuth.builder()
                        .user(user)
                        .build());

        twoFactorAuth.setEnabled(enable);
        if (!enable) {
            clearCode(twoFactorAuth);
        }
        twoFactorRepository.save(twoFactorAuth);

        log.info("2FA {} for user: {}", enable ? "enabled" : "disabled", username);
    }

    // The locked 2FA record, only if both the account and 2FA are enabled
    private Optional<TwoFactorAuth> findActiveForUpdate(String username) {
        return userRepository.findByUsername(username)
                .filter(user -> Boolean.TRUE.equals(user.getEnabled()))
                .flatMap(twoFactorRepository::findWithLockByUser)
                .filter(twoFactorAuth -> Boolean.TRUE.equals(twoFactorAuth.getEnabled()));
    }

    private void issueCode(TwoFactorAuth twoFactorAuth) {
        // Generate 6-digit OTP
        String otpCode = generateOTP();

        // Set OTP and expiration
        twoFactorAuth.setOtpCode(otpCode);
        twoFactorAuth.setOtpExpiresAt(LocalDateTime.now().plusMinutes(OTP_EXPIRATION_MINUTES));
        twoFactorAuth.setOtpVerified(false);

        twoFactorRepository.save(twoFactorAuth);

        // Send OTP via email
        User user = twoFactorAuth.getUser();
        emailService.send2FACode(user.getEmail(), otpCode);

        log.info("OTP generated and sent to user: {}", user.getUsername());
    }

    private void registerFailedAttempt(TwoFactorAuth twoFactorAuth) {
        int attempts = Objects.requireNonNullElse(twoFactorAuth.getOtpAttempts(), 0) + 1;
        twoFactorAuth.setOtpAttempts(attempts);

        if (attempts >= MAX_OTP_ATTEMPTS) {
            log.warn("Too many invalid OTP attempts for user: {}", twoFactorAuth.getUser().getUsername());
            twoFactorAuth.setOtpCode(null);
        }
        twoFactorRepository.save(twoFactorAuth);
    }

    private void clearCode(TwoFactorAuth twoFactorAuth) {
        twoFactorAuth.setOtpCode(null);
        twoFactorAuth.setOtpExpiresAt(null);
        twoFactorAuth.setOtpAttempts(null);
    }

    // Generate random 6-digit OTP
    private String generateOTP() {
        SecureRandom random = new SecureRandom();
        int otp = 100000 + random.nextInt(900000);
        return String.valueOf(otp);
    }
}
