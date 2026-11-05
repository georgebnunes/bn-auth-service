package com.github.grglucastr.bnauthservice.service;

import com.github.grglucastr.bnauthservice.entity.User;
import com.github.grglucastr.bnauthservice.repository.RefreshTokenRepository;
import com.github.grglucastr.bnauthservice.repository.UserRepository;
import com.github.grglucastr.bnauthservice.util.JwtUtil;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Slf4j
@Service
@RequiredArgsConstructor
public class LogoutService {

    private final TokenBlackListService tokenBlackListService;
    private final RefreshTokenRepository refreshTokenRepository;
    private final UserRepository userRepository;
    private final JwtUtil jwtUtil;

    @Transactional
    public void logout(String token){
        UUID userId = jwtUtil.extractUserId(token);

        tokenBlackListService.blacklistToken(token);

        User user = userRepository.findByUuid(userId)
                .orElseThrow(() -> new UsernameNotFoundException("User not found"));

        refreshTokenRepository.deleteByUser(user);

        log.info("User {} logged out successfully", user.getUsername());
    }

    @Transactional
    public void logoutFromAllDevices(String token){
        UUID userId = jwtUtil.extractUserId(token);

        tokenBlackListService.blacklistToken(token);

        User user = userRepository.findByUuid(userId)
                .orElseThrow(() -> new UsernameNotFoundException("User not found"));

        refreshTokenRepository.deleteByUser(user);

        log.info("User {} logged out from all successfully", user.getUsername());
    }
}
