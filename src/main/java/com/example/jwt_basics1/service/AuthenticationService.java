package com.example.jwt_basics1.service;

import com.example.jwt_basics1.config.JwtUtil;
import com.example.jwt_basics1.dto.AuthenticationRequest;
import com.example.jwt_basics1.dto.AuthenticationResponse;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class AuthenticationService {

    private final CustomUserDetailsService customUserDetailsService;
    private final JwtUtil jwtUtil;
    private final PasswordEncoder passwordEncoder;
    private final TokenBlacklistService tokenBlacklistService;

    /**
     * Authenticate user, generate tokens, and store client IP with refresh token.
     */
    public AuthenticationResponse authenticate(AuthenticationRequest authenticationRequest,
                                               HttpServletRequest request) {
        // Load user details
        UserDetails userDetails = customUserDetailsService.loadUserByUsername(authenticationRequest.getUsername());

        // Validate password
        if (!passwordEncoder.matches(authenticationRequest.getPassword(), userDetails.getPassword())) {
            throw new AuthenticationServiceException("Invalid credentials");
        }

        // Get client IP (for tracking)
        String clientIp = extractClientIp(request);

        // Generate new access & refresh tokens
        String accessToken = jwtUtil.generateToken(authenticationRequest, userDetails);
        String refreshToken = jwtUtil.generateRefreshToken(userDetails);

        // Blacklist any previous tokens for this user (optional, good security)
        tokenBlacklistService.blacklistTokensForUser(userDetails.getUsername());

        // Log or track refresh token creation with IP
        System.out.printf("User '%s' logged in from IP %s. Refresh token created.%n",
                userDetails.getUsername(), clientIp);

        // Return tokens and user roles
        return new AuthenticationResponse(accessToken, refreshToken, userDetails.getAuthorities());
    }

    /**
     * Utility method to extract the real client IP address, supporting proxies.
     */
    private String extractClientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isEmpty()) {
            return forwarded.split(",")[0];
        }
        return request.getRemoteAddr();
    }
}
