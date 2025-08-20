package com.bowertech.pmtoolz.auth.service;

import com.bowertech.pmtoolz.auth.dto.AuthRequest;
import com.bowertech.pmtoolz.auth.dto.AuthResponse;
import com.bowertech.pmtoolz.auth.dto.RegisterRequest;

public interface AuthService {
    AuthResponse register(RegisterRequest request);
    AuthResponse authenticate(AuthRequest request);
}