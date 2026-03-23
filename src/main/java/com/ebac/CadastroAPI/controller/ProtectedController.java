package com.ebac.CadastroAPI.controller;

import com.ebac.CadastroAPI.config.JwtTokenProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/protected")
@CrossOrigin(origins = "*")
public class ProtectedController {
    @Autowired
    private JwtTokenProvider jwtTokenProvider;

    @GetMapping("/access")
    public ResponseEntity<?> getAccessMessage(@RequestHeader(value = "Authorization", required = false) String authHeader) {
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            Map<String, String> errorResponse = new HashMap<>();
            errorResponse.put("error", "Você não fez login");
            errorResponse.put("message", "Token não fornecido");
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(errorResponse);
        }

        String token = authHeader.substring(7);
        if (!jwtTokenProvider.validateToken(token)) {
            Map<String, String> errorResponse = new HashMap<>();
            errorResponse.put("error", "Você não fez login");
            errorResponse.put("message", "Token expirado. Sessão finalizada");
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(errorResponse);
        }

        Map<String, String> successResponse = new HashMap<>();
        successResponse.put("message", "Acesso garantido");
        successResponse.put("username", jwtTokenProvider.getTokenUsername(token));
        successResponse.put("status", "Autenticado");
        return ResponseEntity.ok(successResponse);
    }
}
