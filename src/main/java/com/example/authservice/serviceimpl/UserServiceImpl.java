package com.example.authservice.serviceimpl;

import com.example.authservice.dto.request.SignUpRequestDto;
import com.example.authservice.dto.response.LoginResponseDto;
import com.example.authservice.dto.request.LoginRequestDto;
import com.example.authservice.dto.response.SignUpResponseDto;
import com.example.authservice.entity.UserEntity;
import com.example.authservice.repository.UserRepository;
import com.example.authservice.security.JwtUtil;
import com.example.authservice.service.UserService;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class UserServiceImpl implements UserService {

    private final AuthenticationManager authenticationManager;
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtUtil jwtUtil;

    public UserServiceImpl(AuthenticationManager authenticationManager, UserRepository userRepository, PasswordEncoder passwordEncoder, JwtUtil jwtUtil) {
        this.authenticationManager = authenticationManager;
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtUtil = jwtUtil;
    }

    public SignUpResponseDto register(SignUpRequestDto request) {

        SignUpResponseDto response = new SignUpResponseDto();
        response.setEmail(request.getEmail());

        if (userRepository.findByEmail(request.getEmail()).isPresent()) {
            response.setMessage("User already exists");
            return response;
        }

        UserEntity user = UserEntity
                .builder()
                .email(request.getEmail())
                .name(request.getName())
                .password(passwordEncoder.encode(request.getPassword()))
                .build();

        userRepository.save(user);

        response.setMessage("User registered successfully");

        return response;
    }

    @Override
    public LoginResponseDto login(LoginRequestDto request){
        LoginResponseDto response = new LoginResponseDto();
        response.setEmail(request.getEmail());

        Authentication auth=null;
        try {
            auth = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(
                            request.getEmail(),
                            request.getPassword()
                    )
            );
        }catch(AuthenticationException e){
            response.setMessage("Authentication fail!!");
        }

        if(auth != null && auth.isAuthenticated()) {
            response.setAuthToken(jwtUtil.generateToken(request.getEmail()));
            response.setMessage("Login successful");
        }
        else{
            response.setMessage("Login Fail!!!");
            response.setAuthToken(null);
        }

        return response;
    }
}
