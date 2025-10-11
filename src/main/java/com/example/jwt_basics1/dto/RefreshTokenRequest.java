package com.example.jwt_basics1.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class RefreshTokenRequest {

    // השדה שמכיל את ה-Refresh Token שנשלח מהלקוח
    private String refreshToken;
}
