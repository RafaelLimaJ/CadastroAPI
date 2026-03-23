package com.ebac.CadastroAPI.controller;

import com.ebac.CadastroAPI.config.JwtTokenProvider;
import com.ebac.CadastroAPI.dto.AuthRequest;
import com.ebac.CadastroAPI.dto.AuthResponse;
import com.ebac.CadastroAPI.service.UserService;
import com.ebac.CadastroAPI.entity.User;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api")
@CrossOrigin(origins = "*")
public class UserController {
    @Autowired
    private UserService userService;
    @Autowired
    private JwtTokenProvider jwtTokenProvider;

    @PostMapping("/register")
    public ResponseEntity<?> registerUser(@RequestBody AuthRequest authRequest) {
        try {
            User user = userService.registerUser(authRequest.getUsername(), authRequest.getPassword());
            
            Map<String, Object> response = new HashMap<>();
            response.put("message", "Usuário cadastrado com sucesso");
            response.put("userId", user.getId());
            response.put("username", user.getUsername());
            
            return ResponseEntity.status(HttpStatus.CREATED).body(response);
        } catch (RuntimeException e) {
            Map<String, String> errorResponse = new HashMap<>();
            errorResponse.put("error", e.getMessage());
            return ResponseEntity.status(HttpStatus.CONFLICT).body(errorResponse);
        }
    }

    @PostMapping("/login")
    public ResponseEntity<?> loginUser(@RequestBody AuthRequest authRequest) {
        try {
            User user = userService.authenticateUser(authRequest.getUsername(), authRequest.getPassword());
            
            String token = jwtTokenProvider.generateToken(user.getUsername());
            userService.markFirstLoginDone(user.getUsername());
            
            return ResponseEntity.ok(new AuthResponse(token, "Login realizado com sucesso. Token válido por 1 minuto"));
        } catch (RuntimeException e) {
            Map<String, String> errorResponse = new HashMap<>();
            errorResponse.put("error", e.getMessage());
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(errorResponse);
        }
    }
}
