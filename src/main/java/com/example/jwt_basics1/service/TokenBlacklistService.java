package com.example.jwt_basics1.service;

import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Manages blacklisted JWT tokens to prevent reuse of expired or invalidated tokens.
 */
@Service
public class TokenBlacklistService {

    // Map<token, expirationTime>
    private final Map<String, Long> blacklistedTokens = new ConcurrentHashMap<>();

    // Optional: keep track of which tokens belong to which user
    private final Map<String, Set<String>> userTokens = new ConcurrentHashMap<>();

    /**
     * Add a token to the blacklist.
     */
    public void blacklistToken(String token, long expirationTime) {
        cleanupExpiredTokens();
        blacklistedTokens.put(token, expirationTime);
    }

    /**
     * Check if a token is blacklisted.
     */
    public boolean isTokenBlacklisted(String token) {
        cleanupExpiredTokens();
        return blacklistedTokens.containsKey(token);
    }

    /**
     * Remove expired tokens from memory to prevent memory leaks.
     */
    private void cleanupExpiredTokens() {
        long now = Instant.now().toEpochMilli();
        blacklistedTokens.entrySet().removeIf(entry -> entry.getValue() < now);
    }

    /**
     * Blacklist all tokens associated with a user (used on login or logout).
     */
    public void blacklistTokensForUser(String username) {
        Set<String> tokens = userTokens.get(username);
        if (tokens != null) {
            tokens.forEach(token -> blacklistedTokens.put(token, Instant.now().toEpochMilli() + 1000)); // expires soon
            userTokens.remove(username);
        }
    }

    /**
     * Optionally track tokens per user (for login events).
     */
    public void registerTokenForUser(String username, String token) {
        userTokens.computeIfAbsent(username, k -> ConcurrentHashMap.newKeySet()).add(token);
    }
}
