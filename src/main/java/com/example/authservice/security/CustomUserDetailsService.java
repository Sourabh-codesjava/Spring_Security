package com.example.authservice.security;

import com.example.authservice.entity.UserEntity;
import com.example.authservice.repository.UserRepository;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

import java.util.Optional;

@Service
public class CustomUserDetailsService implements UserDetailsService {

    private final UserRepository userRepository;

    public CustomUserDetailsService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @Override
    public UserDetails loadUserByUsername(String userName) throws UsernameNotFoundException {
        Optional<UserEntity> user = userRepository.findByEmail(userName);
        if(user.isPresent()){
            return User.withUsername(user.get().getEmail())
                    .username(user.get().getName())
                    .password(user.get().getPassword())
                    .build();
        }
        throw new UsernameNotFoundException("User not found: "+userName);
    }
}
