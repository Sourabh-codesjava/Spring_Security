package com.example.authservice.controller;

import com.example.authservice.dto.request.SignUpRequestDto;
import com.example.authservice.dto.response.LoginResponseDto;
import com.example.authservice.dto.request.LoginRequestDto;
import com.example.authservice.dto.response.SignUpResponseDto;
import com.example.authservice.serviceimpl.UserServiceImpl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/auth")
@CrossOrigin(origins = "http://localhost:5173")
public class AuthController {

    private final UserServiceImpl userServiceImpl;

    public AuthController(UserServiceImpl userServiceImpl) {
        this.userServiceImpl = userServiceImpl;
    }

    @PostMapping("/signup")
    public ResponseEntity<SignUpResponseDto> signup(@RequestBody SignUpRequestDto user) {
        return ResponseEntity.ok(userServiceImpl.register(user));
    }

    @PostMapping("/login")
    public ResponseEntity<LoginResponseDto> login(@RequestBody LoginRequestDto request) {
        return ResponseEntity.ok(userServiceImpl.login(request));
    }

    @GetMapping("/test")
    public String test(){
        return "hello from Auth Service!";
    }}
