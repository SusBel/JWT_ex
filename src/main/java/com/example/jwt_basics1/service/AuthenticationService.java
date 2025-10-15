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
     * Authenticate user, generate tokens, store client IP with refresh token.
     * Also blacklists any old tokens belonging to this user for security.
     *
     * @param authenticationRequest the user's login credentials
     * @param request               the HTTP request (used to extract client IP)
     * @return AuthenticationResponse containing new access & refresh tokens
     */
    public AuthenticationResponse authenticate(AuthenticationRequest authenticationRequest,
                                               HttpServletRequest request) {

        // 1. Load user details by username
        UserDetails userDetails = customUserDetailsService.loadUserByUsername(authenticationRequest.getUsername());

        // 2. Validate password
        if (!passwordEncoder.matches(authenticationRequest.getPassword(), userDetails.getPassword())) {
            throw new AuthenticationServiceException("Invalid credentials");
        }

        // 3. Extract the real client IP (supporting reverse proxies)
        String clientIp = extractClientIp(request);

        // 4. Blacklist any previous tokens belonging to this user
        //    (prevents token reuse from previous sessions)
        tokenBlacklistService.blacklistTokensForUser(userDetails.getUsername());

        // 5. Generate new access & refresh tokens
        String accessToken = jwtUtil.generateToken(authenticationRequest, userDetails);
        String refreshToken = jwtUtil.generateRefreshToken(userDetails);

        // 6. Optionally track/store IP associated with refresh token
        //    (you could store this in a DB or in-memory map if needed)
        System.out.printf("User '%s' logged in from IP %s. Refresh token created.%n",
                userDetails.getUsername(), clientIp);

        // 7. Return tokens and user authorities
        return new AuthenticationResponse(accessToken, refreshToken, userDetails.getAuthorities());
    }

    /**
     * Utility method to extract the real client IP address, even if behind a proxy.
     */
    private String extractClientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isEmpty()) {
            // If multiple IPs exist (proxy chain), take the first one
            return forwarded.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }
}
