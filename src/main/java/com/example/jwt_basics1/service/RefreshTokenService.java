package com.example.jwt_basics1.service;

import com.example.jwt_basics1.config.JwtUtil;
import com.example.jwt_basics1.dto.AuthenticationResponse;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class RefreshTokenService {

    private final JwtUtil jwtUtil;
    private final UserDetailsService userDetailsService;
    private final TokenBlacklistService tokenBlacklistService;

    /**
     * Validate the provided refresh token, check blacklist, and generate a new access token.
     *
     * @param refreshToken the refresh token sent by the client
     * @param request      the HTTP request (for IP logging)
     * @return AuthenticationResponse containing new access token and same refresh token
     */
    public AuthenticationResponse refreshAccessToken(String refreshToken, HttpServletRequest request) {
        // Check if token is blacklisted
        if (tokenBlacklistService.isTokenBlacklisted(refreshToken)) {
            throw new RuntimeException("Refresh token is blacklisted");
        }

        // Extract username and IP
        String username = jwtUtil.extractUsername(refreshToken);
        String userIp = extractClientIp(request);

        // Load user details
        UserDetails userDetails = userDetailsService.loadUserByUsername(username);

        // Validate token
        boolean isValid = jwtUtil.validateToken(refreshToken, userDetails);
        if (!isValid) {
            // add token to blacklist to prevent reuse
            tokenBlacklistService.blacklistToken(refreshToken, System.currentTimeMillis());
            throw new RuntimeException("Invalid or expired refresh token");
        }

        // Generate new access token
        String newAccessToken = jwtUtil.generateToken(null, userDetails);

        // Add old refresh token to blacklist (used once)
        long expirationTime = jwtUtil.extractExpiration(refreshToken).getTime();
        tokenBlacklistService.blacklistToken(refreshToken, expirationTime);

        // Return both tokens
        return new AuthenticationResponse(newAccessToken, refreshToken, userDetails.getAuthorities());
    }

    /**
     * Utility method to safely extract client IP (supports proxies).
     */
    private String extractClientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isEmpty()) {
            return forwarded.split(",")[0]; // if multiple IPs, take the first
        }
        return request.getRemoteAddr();
    }
}
