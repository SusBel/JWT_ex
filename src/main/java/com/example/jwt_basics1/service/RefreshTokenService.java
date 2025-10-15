package com.example.jwt_basics1.service;

import com.example.jwt_basics1.config.JwtUtil;
import com.example.jwt_basics1.dto.AuthenticationResponse;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.stereotype.Service;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
@RequiredArgsConstructor
public class RefreshTokenService {

    private final JwtUtil jwtUtil;
    private final UserDetailsService userDetailsService;
    private final TokenBlacklistService tokenBlacklistService;

    // אחסון IP של המשתמש עבור כל refresh token
    private final Map<String, String> refreshTokenIpMap = new ConcurrentHashMap<>();

    /**
     * רישום טוקן רענון חדש עם IP בזמן התחברות
     */
    public void registerRefreshToken(String refreshToken, String ipAddress) {
        refreshTokenIpMap.put(refreshToken, ipAddress);
    }

    /**
     * Validate the provided refresh token and generate a new access token.
     */
    public AuthenticationResponse refreshAccessToken(String refreshToken, HttpServletRequest request) {
        // 1. בדיקה אם הטוקן ברשימה השחורה
        if (tokenBlacklistService.isTokenBlacklisted(refreshToken)) {
            throw new RuntimeException("This refresh token is blacklisted");
        }

        // 2. חילוץ שם משתמש מתוך refresh token
        String username = jwtUtil.extractUsername(refreshToken);
        UserDetails userDetails = userDetailsService.loadUserByUsername(username);

        // 3. אימות תקינות הטוקן
        boolean isValid = jwtUtil.validateToken(refreshToken, userDetails);
        if (!isValid) {
            tokenBlacklistService.blacklistToken(refreshToken, jwtUtil.extractExpiration(refreshToken).getTime());
            throw new RuntimeException("Invalid or expired refresh token");
        }

        // 4. בדיקת IP – האם זהה לזה ששמרנו
        String storedIp = refreshTokenIpMap.get(refreshToken);
        String currentIp = request.getRemoteAddr();
        if (storedIp == null || !storedIp.equals(currentIp)) {
            tokenBlacklistService.blacklistToken(refreshToken, jwtUtil.extractExpiration(refreshToken).getTime());
            throw new RuntimeException("Refresh token request from different IP address");
        }

        // 5. יצירת access token חדש
        String newAccessToken = jwtUtil.generateToken(null, userDetails);

        // 6. הוספת הטוקן הישן לרשימה השחורה (לא להשתמש בו שוב)
        tokenBlacklistService.blacklistToken(refreshToken, jwtUtil.extractExpiration(refreshToken).getTime());

        // 7. יצירת refresh token חדש עם IP חדש
        String newRefreshToken = jwtUtil.generateRefreshToken(userDetails);
        registerRefreshToken(newRefreshToken, currentIp);

        return new AuthenticationResponse(newAccessToken, newRefreshToken, userDetails.getAuthorities());
    }
}
