package com.example.jwt_basics1.service;

import com.example.jwt_basics1.config.JwtUtil;
import com.example.jwt_basics1.dto.AuthenticationResponse;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.stereotype.Service;

@Service
public class RefreshTokenService {

    private final JwtUtil jwtUtil;
    private final UserDetailsService userDetailsService;

    public RefreshTokenService(JwtUtil jwtUtil, UserDetailsService userDetailsService) {
        this.jwtUtil = jwtUtil;
        this.userDetailsService = userDetailsService;
    }

    /**
     * Validate the provided refresh token and generate a new access token.
     *
     * @param refreshToken the refresh token sent by the client
     * @return AuthenticationResponse containing new access token and the same refresh token
     */
    public AuthenticationResponse refreshAccessToken(String refreshToken) {
        // 1. Extract username from the refresh token
        String username = jwtUtil.extractUsername(refreshToken);

        // 2. Load user details
        UserDetails userDetails = userDetailsService.loadUserByUsername(username);

        // 3. Validate refresh token
        boolean isValid = jwtUtil.validateToken(refreshToken, userDetails);
        if (!isValid) {
            throw new RuntimeException("Invalid or expired refresh token");
        }

        // 4. Generate new access token
        String newAccessToken = jwtUtil.generateToken(null, userDetails); // null for AuthenticationRequest

        // 5. Return response with new access token and original refresh token
        return new AuthenticationResponse(newAccessToken, refreshToken, userDetails.getAuthorities());
    }
}
