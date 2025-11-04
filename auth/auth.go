
package auth

import (
    "github.com/golang-jwt/jwt/v5"
)

// GenerateJWT generates a signed JWT string using the provided claims and secret key.
func GenerateJWT(claims jwt.MapClaims, jwtKey []byte) (string, error) {
    token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)

    tokenString, err := token.SignedString(jwtKey)
    if err != nil {
        return "", err
    }
    return tokenString, nil
}

// ValidateJWT validates and parses a JWT string using the provided secret key.
// It returns the parsed token if valid.
func ValidateJWT(tokenStr string, jwtKey []byte) (*jwt.Token, error) {
    return jwt.Parse(tokenStr, func(token *jwt.Token) (interface{}, error) {
        // Ensure the signing method is HMAC
        if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
            return nil, jwt.ErrSignatureInvalid
        }
        return jwtKey, nil
    })
}
