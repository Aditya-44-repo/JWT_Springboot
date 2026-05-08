package com.aditya.security.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.NonNull;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Component
@RequiredArgsConstructor // it will declare constructor for all final fiels variables in the class
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtService jwtService;// to extract the userEmail from the jwt token

    public JwtAuthenticationFilter(JwtService jwtService) {
        this.jwtService = jwtService;
    }

    @Override
    protected void doFilterInternal(@NonNull HttpServletRequest request,
                                    @NonNull HttpServletResponse response,  //it will be called for every page so that we can authenticate with the jwt token
                                    @NonNull FilterChain filterChain) // filter chain is the concept where the file runs before any servlet
            throws ServletException, IOException {
            final String authHeader =request.getHeader("Authorization"); //Header's name, it will get the header named Authorization from the request
            final String jwt;
            final String userEmail; // userEmail = userName
            if(authHeader == null || !authHeader.startsWith("Bearer ")){
            filterChain.doFilter(request,response); //we will just pass the request and response to the next filter in the chain where the authentication will be done
            return; //stops the exection of the method
            }
            //Extracting the token from the header
                jwt=authHeader.substring(7); // the bearer+space is 7 characters
                userEmail=jwtService.extractUsername(jwt); // to extract the userEmail from jwt token but we need a class to do that i.e JwtService class

    }
}
// After checking the jwt token we will call the databse for userdetails to check if he is the user