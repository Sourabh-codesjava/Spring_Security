package com.example.authservice.service;

import com.example.authservice.dto.response.LoginResponseDto;
import com.example.authservice.dto.request.LoginRequestDto;

public interface UserService {
    public LoginResponseDto login(LoginRequestDto request);
}
