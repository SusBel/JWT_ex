package com.example.jwt_basics1.dto;

import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.springframework.security.core.GrantedAuthority;
import java.util.Collection;

/*
 * The AuthenticationResponse class is used to store the access token, refresh token, and roles.
 * It is used in the authentication controller for login and token refresh.
 */
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
public class AuthenticationResponse {

    private String accessToken;
    private String refreshToken;
    private Collection<? extends GrantedAuthority> roles;
}
