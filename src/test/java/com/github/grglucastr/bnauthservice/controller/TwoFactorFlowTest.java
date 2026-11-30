package com.github.grglucastr.bnauthservice.controller;

import com.github.grglucastr.bnauthservice.entity.TwoFactorAuth;
import com.github.grglucastr.bnauthservice.entity.User;
import com.github.grglucastr.bnauthservice.repository.TwoFactorAuthRepository;
import com.github.grglucastr.bnauthservice.repository.UserRepository;
import com.github.grglucastr.bnauthservice.service.TwoFactorAuthService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class TwoFactorFlowTest {

    @Container
    @ServiceConnection
    static PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:18.1");

    @Container
    @ServiceConnection(name = "redis")
    static GenericContainer<?> redis = new GenericContainer<>("redis:8.2.4").withExposedPorts(6379);

    private final MockMvc mockMvc;
    private final TwoFactorAuthRepository twoFactorRepository;
    private final UserRepository userRepository;
    private final TwoFactorAuthService twoFactorAuthService;

    @Autowired
    TwoFactorFlowTest(MockMvc mockMvc,
                      TwoFactorAuthRepository twoFactorRepository,
                      UserRepository userRepository,
                      TwoFactorAuthService twoFactorAuthService) {
        this.mockMvc = mockMvc;
        this.twoFactorRepository = twoFactorRepository;
        this.userRepository = userRepository;
        this.twoFactorAuthService = twoFactorAuthService;
    }

    @Test
    void tokensCannotBeObtainedWithoutThePassword() throws Exception {
        twoFactorRepository.deleteAll();
        User admin = userRepository.findByUsername("admin").orElseThrow();

        // Ask for a code without ever sending the password
        mockMvc.perform(post("/api/v1/auth/resend-2fa")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"username":"admin"}"""));

        // Use the stored code if one was created, otherwise any code
        String code = twoFactorRepository.findByUser(admin)
                .map(TwoFactorAuth::getOtpCode)
                .orElse("000000");

        mockMvc.perform(post("/api/v1/auth/verify-2fa")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"admin","otpCode":"%s"}""".formatted(code)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void resendNeverCreatesATwoFactorRecord() throws Exception {
        twoFactorRepository.deleteAll();
        User admin = userRepository.findByUsername("admin").orElseThrow();

        mockMvc.perform(post("/api/v1/auth/resend-2fa")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"admin"}"""))
                .andExpect(status().isOk());

        assertTrue(twoFactorRepository.findByUser(admin).isEmpty());
    }

    @Test
    void resendWithoutAPasswordLoginIssuesNoCode() throws Exception {
        twoFactorRepository.deleteAll();
        twoFactorAuthService.toggle2FA("john", true);
        User john = userRepository.findByUsername("john").orElseThrow();

        mockMvc.perform(post("/api/v1/auth/resend-2fa")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john"}"""))
                .andExpect(status().isOk());

        assertNull(twoFactorRepository.findByUser(john).orElseThrow().getOtpCode());
    }

    @Test
    void resendAnswersTheSameForUnknownAndKnownUsers() throws Exception {
        twoFactorRepository.deleteAll();
        twoFactorAuthService.toggle2FA("john", true);

        // Password login, so john has a pending code
        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john","password":"pass123"}"""))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.requires2FA").value(true));

        String knownUserResponse = mockMvc.perform(post("/api/v1/auth/resend-2fa")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john"}"""))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        String unknownUserResponse = mockMvc.perform(post("/api/v1/auth/resend-2fa")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"nobody"}"""))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        assertEquals(knownUserResponse, unknownUserResponse);
    }

    @Test
    void passwordLoginFollowedByTheCorrectCodeReturnsTokens() throws Exception {
        twoFactorRepository.deleteAll();
        twoFactorAuthService.toggle2FA("john", true);
        User john = userRepository.findByUsername("john").orElseThrow();

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john","password":"pass123"}"""))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.requires2FA").value(true));

        // The code is sent by e-mail, so read it from the database
        String code = twoFactorRepository.findByUser(john).orElseThrow().getOtpCode();

        mockMvc.perform(post("/api/v1/auth/verify-2fa")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john","otpCode":"%s"}""".formatted(code)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty());
    }

    @Test
    void aUsedCodeIsRejected() throws Exception {
        twoFactorRepository.deleteAll();
        twoFactorAuthService.toggle2FA("john", true);
        User john = userRepository.findByUsername("john").orElseThrow();

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john","password":"pass123"}"""))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.requires2FA").value(true));

        String code = twoFactorRepository.findByUser(john).orElseThrow().getOtpCode();

        // First use works
        mockMvc.perform(post("/api/v1/auth/verify-2fa")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john","otpCode":"%s"}""".formatted(code)))
                .andExpect(status().isOk());

        // Second use of the same code does not
        mockMvc.perform(post("/api/v1/auth/verify-2fa")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john","otpCode":"%s"}""".formatted(code)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void anExpiredCodeIsRejectedAndNotReplacedByResend() throws Exception {
        twoFactorRepository.deleteAll();
        twoFactorAuthService.toggle2FA("john", true);
        User john = userRepository.findByUsername("john").orElseThrow();

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john","password":"pass123"}"""))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.requires2FA").value(true));

        // Force the code to be expired
        TwoFactorAuth twoFactorAuth = twoFactorRepository.findByUser(john).orElseThrow();
        twoFactorAuth.setOtpExpiresAt(LocalDateTime.now().minusSeconds(1));
        twoFactorRepository.save(twoFactorAuth);
        String expiredCode = twoFactorAuth.getOtpCode();

        mockMvc.perform(post("/api/v1/auth/verify-2fa")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john","otpCode":"%s"}""".formatted(expiredCode)))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(post("/api/v1/auth/resend-2fa")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john"}"""))
                .andExpect(status().isOk());

        String codeAfterResend = twoFactorRepository.findByUser(john).orElseThrow().getOtpCode();
        assertEquals(expiredCode, codeAfterResend);
    }

    @Test
    void fourWrongCodesStillAllowTheCorrectOne() throws Exception {
        twoFactorRepository.deleteAll();
        twoFactorAuthService.toggle2FA("john", true);
        User john = userRepository.findByUsername("john").orElseThrow();

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john","password":"pass123"}"""))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.requires2FA").value(true));

        String code = twoFactorRepository.findByUser(john).orElseThrow().getOtpCode();

        // 000000 is never a real code: they go from 100000 to 999999
        for (int attempt = 1; attempt <= 4; attempt++) {
            mockMvc.perform(post("/api/v1/auth/verify-2fa")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {"username":"john","otpCode":"000000"}"""))
                    .andExpect(status().isUnauthorized());
        }

        mockMvc.perform(post("/api/v1/auth/verify-2fa")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john","otpCode":"%s"}""".formatted(code)))
                .andExpect(status().isOk());
    }

    @Test
    void fiveWrongCodesInvalidateTheCorrectOne() throws Exception {
        twoFactorRepository.deleteAll();
        twoFactorAuthService.toggle2FA("john", true);
        User john = userRepository.findByUsername("john").orElseThrow();

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john","password":"pass123"}"""))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.requires2FA").value(true));

        String code = twoFactorRepository.findByUser(john).orElseThrow().getOtpCode();

        // 000000 is never a real code: they go from 100000 to 999999
        for (int attempt = 1; attempt <= 5; attempt++) {
            mockMvc.perform(post("/api/v1/auth/verify-2fa")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {"username":"john","otpCode":"000000"}"""))
                    .andExpect(status().isUnauthorized());
        }

        mockMvc.perform(post("/api/v1/auth/verify-2fa")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john","otpCode":"%s"}""".formatted(code)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void resendDoesNotResetTheAttemptCount() throws Exception {
        twoFactorRepository.deleteAll();
        twoFactorAuthService.toggle2FA("john", true);
        User john = userRepository.findByUsername("john").orElseThrow();

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john","password":"pass123"}"""))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.requires2FA").value(true));

        // 3 wrong attempts (000000 is never a real code)
        for (int attempt = 1; attempt <= 3; attempt++) {
            mockMvc.perform(post("/api/v1/auth/verify-2fa")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {"username":"john","otpCode":"000000"}"""))
                    .andExpect(status().isUnauthorized());
        }

        mockMvc.perform(post("/api/v1/auth/resend-2fa")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john"}"""))
                .andExpect(status().isOk());

        String newCode = twoFactorRepository.findByUser(john).orElseThrow().getOtpCode();

        // 2 more wrong attempts make 5 in total
        for (int attempt = 4; attempt <= 5; attempt++) {
            mockMvc.perform(post("/api/v1/auth/verify-2fa")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {"username":"john","otpCode":"000000"}"""))
                    .andExpect(status().isUnauthorized());
        }

        mockMvc.perform(post("/api/v1/auth/verify-2fa")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john","otpCode":"%s"}""".formatted(newCode)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void aNewPasswordLoginResetsTheAttemptCount() throws Exception {
        twoFactorRepository.deleteAll();
        twoFactorAuthService.toggle2FA("john", true);
        User john = userRepository.findByUsername("john").orElseThrow();

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john","password":"pass123"}"""))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.requires2FA").value(true));

        // Use up all 5 attempts (000000 is never a real code)
        for (int attempt = 1; attempt <= 5; attempt++) {
            mockMvc.perform(post("/api/v1/auth/verify-2fa")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {"username":"john","otpCode":"000000"}"""))
                    .andExpect(status().isUnauthorized());
        }

        // Log in with the password again
        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john","password":"pass123"}"""))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.requires2FA").value(true));

        String newCode = twoFactorRepository.findByUser(john).orElseThrow().getOtpCode();

        mockMvc.perform(post("/api/v1/auth/verify-2fa")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john","otpCode":"%s"}""".formatted(newCode)))
                .andExpect(status().isOk());
    }

    @Test
    void wrongCodesSentInParallelAreAllCounted() throws Exception {
        twoFactorRepository.deleteAll();
        twoFactorAuthService.toggle2FA("john", true);
        User john = userRepository.findByUsername("john").orElseThrow();

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john","password":"pass123"}"""))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.requires2FA").value(true));

        String code = twoFactorRepository.findByUser(john).orElseThrow().getOtpCode();

        // Each guess waits for the signal, so all 5 are sent at the same time
        var start = new CountDownLatch(1);
        Callable<Void> wrongGuess = () -> {
            start.await();
            mockMvc.perform(post("/api/v1/auth/verify-2fa")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {"username":"john","otpCode":"000000"}"""))
                    .andExpect(status().isUnauthorized());
            return null;
        };

        try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            var guesses = new ArrayList<Future<Void>>();
            for (int i = 0; i < 5; i++) {
                guesses.add(executor.submit(wrongGuess));
            }
            start.countDown();
            for (var guess : guesses) {
                guess.get();
            }
        }

        // If any attempt had been lost, the correct code would still work
        mockMvc.perform(post("/api/v1/auth/verify-2fa")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john","otpCode":"%s"}""".formatted(code)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void aCodeIsRejectedOnceTheAccountIsDisabled() throws Exception {
        twoFactorRepository.deleteAll();
        twoFactorAuthService.toggle2FA("john", true);
        User john = userRepository.findByUsername("john").orElseThrow();

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john","password":"pass123"}"""))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.requires2FA").value(true));

        String code = twoFactorRepository.findByUser(john).orElseThrow().getOtpCode();

        john.setEnabled(false);
        userRepository.save(john);

        try {
            mockMvc.perform(post("/api/v1/auth/verify-2fa")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {"username":"john","otpCode":"%s"}""".formatted(code)))
                    .andExpect(status().isUnauthorized());
        } finally {
            // The other tests need john enabled
            john.setEnabled(true);
            userRepository.save(john);
        }
    }

    @Test
    void disablingTwoFactorDiscardsThePendingCode() throws Exception {
        twoFactorRepository.deleteAll();
        twoFactorAuthService.toggle2FA("john", true);
        User john = userRepository.findByUsername("john").orElseThrow();

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john","password":"pass123"}"""))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.requires2FA").value(true));

        String code = twoFactorRepository.findByUser(john).orElseThrow().getOtpCode();

        // Rejected while 2FA is off
        twoFactorAuthService.toggle2FA("john", false);

        mockMvc.perform(post("/api/v1/auth/verify-2fa")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john","otpCode":"%s"}""".formatted(code)))
                .andExpect(status().isUnauthorized());

        // Still rejected after 2FA is turned back on
        twoFactorAuthService.toggle2FA("john", true);

        mockMvc.perform(post("/api/v1/auth/verify-2fa")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john","otpCode":"%s"}""".formatted(code)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void everyVerificationFailureLooksTheSame() throws Exception {
        twoFactorRepository.deleteAll();
        twoFactorAuthService.toggle2FA("john", true);

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john","password":"pass123"}"""))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.requires2FA").value(true));

        // 000000 is never a real code: they go from 100000 to 999999
        String wrongCodeResponse = mockMvc.perform(post("/api/v1/auth/verify-2fa")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"john","otpCode":"000000"}"""))
                .andExpect(status().isUnauthorized())
                .andReturn().getResponse().getContentAsString();

        String unknownUserResponse = mockMvc.perform(post("/api/v1/auth/verify-2fa")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"nobody","otpCode":"000000"}"""))
                .andExpect(status().isUnauthorized())
                .andReturn().getResponse().getContentAsString();

        // admin has no 2FA record
        String noTwoFactorResponse = mockMvc.perform(post("/api/v1/auth/verify-2fa")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"admin","otpCode":"000000"}"""))
                .andExpect(status().isUnauthorized())
                .andReturn().getResponse().getContentAsString();

        assertEquals(wrongCodeResponse, unknownUserResponse);
        assertEquals(wrongCodeResponse, noTwoFactorResponse);
    }
}
