package app

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/clerk/clerk-sdk-go/v2"
	clerkhttp "github.com/clerk/clerk-sdk-go/v2/http"
)

func Start() {
	clerkSecretKey := os.Getenv("CLERK_SECRET_KEY")

	if clerkSecretKey == "" {
		log.Panicf("The environment variable `CLERK_SECRET_KEY` must be set.")
	}

	clerk.SetKey(clerkSecretKey)

	mux := http.NewServeMux()

	fs := http.FileServer(http.Dir("static"))

	// Handle requests to the root path ("/") using the file server.
	mux.Handle("/", fs)

	protectedHandler := http.HandlerFunc(protectedRoute)
	mux.Handle(
		"GET /protected",
		clerkhttp.WithHeaderAuthorization(
			clerkhttp.AuthorizationJWTExtractor(
				AuthorizationOrCookieJWTExtractor))(protectedHandler),
	)

	// starting server
	address := "0.0.0.0"
	port := "8080"
	log.Printf("Starting server on %s:%s ...", address, port)
	log.Fatal(http.ListenAndServe(fmt.Sprintf("%s:%s", address, port), mux))
}

func protectedRoute(w http.ResponseWriter, r *http.Request) {
	claims, ok := clerk.SessionClaimsFromContext(r.Context())
	if !ok {
		fmt.Println(claims)
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"access": "unauthorized"}`))
		return
	}
	fmt.Fprintf(w, `{"user_id": "%s"}`, claims.Subject)
}

// v2 API does not support cookies directly
// this implementation comes from here:
// https://github.com/clerk/clerk-sdk-go/issues/129
func AuthorizationOrCookieJWTExtractor(r *http.Request) string {
	authorization := strings.TrimSpace(r.Header.Get("Authorization"))
	authorization = strings.TrimPrefix(authorization, "Bearer ")
	if authorization == "" {
		sessionCookie, err := r.Cookie("__session")
		if err != nil {
			authorization = ""
		} else {
			authorization = sessionCookie.Value
		}
	}
	return authorization
}
