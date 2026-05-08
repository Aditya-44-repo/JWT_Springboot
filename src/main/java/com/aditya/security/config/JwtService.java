package com.aditya.security.config;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtBuilder;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;
import javax.crypto.SecretKey;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;


//This class is used to generate the jwt token and to extract the userEmail(userName) from the jwt token and to validate the jwt token and to check if the token is expired or not
@Service
public class JwtService {

    private static String SECRET_KEY="d5827b4e46894c4838830ab4f451f2022b57aa9d70e9155479e5d5f78021ea28";

    //Extracting claims from the jwt token and then we will extract the userEmail from the claims
    public <T> T extractClaim(String token, java.util.function.Function<Claims, T> claimsResolver){
        final Claims claims=extractAllClaims(token);
        return claimsResolver.apply(claims);
    }

    public String extractUsername(String token){
        return extractClaim(token, Claims::getSubject);
    }

    //How to generate the jwt token without any extra claims
    public String generateToken(UserDetails userDetails){
        return generateToken(new HashMap<>(),userDetails);
    }


    //Generating the jwt token for the user and we will pass the userdetails to get the username and we will pass the extra claims to add some extra information in the jwt token like role and etc
    public String generateToken(
        Map<String, Object> extraClaims,
                UserDetails userDetails
    ){
        return Jwts
                .builder()
                .setClaims(extraClaims)
                .setSubject(userDetails.getUsername())
                .issuedAt(new Date(System.currentTimeMillis()))
                .setExpiration(new Date(System.currentTimeMillis()+1000*60*24))
                .signWith(getSigningKey(), SignatureAlgorithm.HS256)
                .compact();
    }

    //This function is used to check weather the token is valid or not
    //we need userdetails to check it the token is related to that user or not
    public boolean isTokenValid(String token, UserDetails userDetails){
        final String username=extractUsername(token);
        return (username.equals (userDetails .getUsername())) && !isTokenExpired(token);
    }

    public boolean isTokenExpired(String token){
        return extractTokenExpiration(token).before(new Date());
    }

    private Date extractTokenExpiration(String token) {
        return extractClaim(token, Claims::getExpiration);
    }

    private Claims extractAllClaims(String token){
        return Jwts.parser()
                .setSigningKey(getSigningKey())
                .build()
                .parseClaimsJws(token)
                .getBody();
    }
    // the signinkey is the key that is used to sign the jwt token which connects the jwt token with the secret key(user) and it is used to verify the jwt token when we receive it from the client
    private SecretKey getSigningKey() {
        byte[] keyBytes= Decoders.BASE64.decode(SECRET_KEY);
        return Keys.hmacShaKeyFor(keyBytes);
    }
}

