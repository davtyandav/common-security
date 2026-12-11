package com.davdavtyan.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.lang.NonNull;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Arrays;
import java.util.List;

@Component
public class GatewayHeaderFilter extends OncePerRequestFilter {

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    @NonNull HttpServletResponse response,
                                    @NonNull FilterChain filterChain)
            throws ServletException, IOException {

        // Достаем заголовки, подготовленные в API Gateway
        String userEmail = request.getHeader("X-User-Email");
        String userRoles = request.getHeader("X-User-Roles");

        if (userEmail != null && !userEmail.isBlank() && noAuthenticationYet()) {
            List<SimpleGrantedAuthority> authorities = toAuthorities(userRoles);

            // Без ролей не аутентифицируем: пользователь без прав не должен проходить как вошедший
            if (!authorities.isEmpty()) {
                // Создаем объект аутентификации без проверки пароля (так как Gateway уже провалидировал JWT)
                var authToken = new UsernamePasswordAuthenticationToken(userEmail, null, authorities);

                SecurityContextHolder.getContext()
                        .setAuthentication(authToken);
            }
        }

        filterChain.doFilter(request, response);
    }

    // Преобразуем строки ролей в объекты GrantedAuthority; пустые элементы пропускаются
    private List<SimpleGrantedAuthority> toAuthorities(String userRoles) {
        if (userRoles == null) {
            return List.of();
        }
        return Arrays.stream(userRoles.split(","))
                .map(String::trim)
                .filter(role -> !role.isEmpty())
                .map(role -> role.startsWith("ROLE_")
                        ? role
                        : "ROLE_" + role)
                .map(SimpleGrantedAuthority::new)
                .toList();
    }

    private boolean noAuthenticationYet() {
        return SecurityContextHolder.getContext().getAuthentication() == null;
    }

}