package com.example.jwt_basics1.config;

public class JwtProperties {

    // Access Token — short-lived (e.g., 5 minutes)
    public static final int EXPIRATION_TIME = 300_000; // 5 minutes (in milliseconds)

    // The TOKEN_PREFIX constant is used to prefix the JWT in the Authorization header
    public static final String TOKEN_PREFIX = "Bearer ";

    // The HEADER_STRING constant is used to set the key of the Authorization header
    public static final String HEADER_STRING = "Authorization";

    // -----------------------------
    // Refresh Token configuration
    // -----------------------------

    // The REFRESH_EXPIRATION_TIME constant defines the refresh token validity (e.g., 3 days)
    public static final long REFRESH_EXPIRATION_TIME = 3 * 24 * 60 * 60 * 1000L; // 3 days in milliseconds

    // The REFRESH_TOKEN_PREFIX constant is used to prefix the refresh token
    public static final String REFRESH_TOKEN_PREFIX = "Refresh ";

    // The REFRESH_HEADER_STRING constant is used to set the key of the refresh token header
    public static final String REFRESH_HEADER_STRING = "Refresh-Token";
}
