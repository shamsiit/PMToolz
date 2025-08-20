package com.bowertech.pmtoolz.auth.service.impl;

import com.bowertech.pmtoolz.auth.dto.AuthRequest;
import com.bowertech.pmtoolz.auth.dto.AuthResponse;
import com.bowertech.pmtoolz.auth.dto.RegisterRequest;
import com.bowertech.pmtoolz.auth.model.Role;
import com.bowertech.pmtoolz.auth.model.User;
import com.bowertech.pmtoolz.auth.repository.UserRepository;
import com.bowertech.pmtoolz.auth.service.AuthService;
import com.bowertech.pmtoolz.security.JwtUtil;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class AuthServiceImpl implements AuthService {
    private final UserRepository userRepo;
    private final PasswordEncoder encoder;
    private final JwtUtil jwtUtil;
    private final AuthenticationManager authManager;

    @Override
    public AuthResponse register(RegisterRequest request) {
        User user = User.builder()
                .username(request.getUsername())
                .email(request.getEmail())
                .password(encoder.encode(request.getPassword()))
                .role(Role.USER)
                .build();
        userRepo.save(user);
        return new AuthResponse(jwtUtil.generateToken(user.getUsername()));
    }

    @Override
    public AuthResponse authenticate(AuthRequest request) {
        authManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.getUsername(), request.getPassword()));
        return new AuthResponse(jwtUtil.generateToken(request.getUsername()));
    }
}