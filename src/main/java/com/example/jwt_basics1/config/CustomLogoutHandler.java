package com.example.jwt_basics1.config;

import com.example.jwt_basics1.service.TokenBlacklistService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.logout.LogoutHandler;
import org.springframework.stereotype.Component;

import java.util.Date;

/**
 * Custom logout handler that blacklists access tokens upon logout.
 */
@Component
@RequiredArgsConstructor
public class CustomLogoutHandler implements LogoutHandler {

    private final TokenBlacklistService tokenBlacklistService;
    private final JwtUtil jwtUtil;

    @Override
    public void logout(HttpServletRequest request, HttpServletResponse response, Authentication authentication) {
        String authHeader = request.getHeader("Authorization");

        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            String token = authHeader.substring(7);

            try {
                // Extract expiration time from token
                Date expirationDate = jwtUtil.extractExpiration(token);
                long expirationMillis = expirationDate.getTime();

                // Add token to blacklist
                tokenBlacklistService.blacklistToken(token, expirationMillis);

                // Optionally extract username for logging
                String username = jwtUtil.extractUsername(token);
                System.out.printf("User '%s' logged out. Token blacklisted until %s.%n",
                        username, expirationDate);

            } catch (Exception e) {
                System.err.println("Failed to blacklist token during logout: " + e.getMessage());
            }

        } else {
            System.out.println("Logout attempted without a valid Bearer token in Authorization header.");
        }
    }
}
