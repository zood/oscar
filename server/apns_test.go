package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAPNSLocationTokens(t *testing.T) {
	api := testHTTPAPI(t)
	hndlr := newOscarRouter(api)

	userA, keyPairA := createTestUser(t, api.db, api.kvs)
	userB, keyPairB := createTestUser(t, api.db, api.kvs)
	accessTokenA := loginTestUser(t, api, userA, keyPairA)
	accessTokenB := loginTestUser(t, api, userB, keyPairB)

	send := func(method, path, accessToken string, body []byte) int {
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		r.Header.Set("X-Oscar-Access-Token", accessToken)
		w := httptest.NewRecorder()
		hndlr.ServeHTTP(w, r)
		return w.Code
	}
	tokensOf := func(userID int64) []string {
		tokens, err := api.db.APNSLocationTokensRaw(userID)
		require.NoError(t, err)
		return tokens
	}
	body := []byte(`{"token":"device-token"}`)

	code := send(http.MethodPost, "/1/users/me/apns-location-tokens", accessTokenA, body)
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, []string{"device-token"}, tokensOf(userA.ID))

	// Registering the same token again doesn't add a second row.
	code = send(http.MethodPost, "/1/users/me/apns-location-tokens", accessTokenA, body)
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, []string{"device-token"}, tokensOf(userA.ID))

	// Another user signing in on the same device takes the token over.
	code = send(http.MethodPost, "/1/users/me/apns-location-tokens", accessTokenB, body)
	require.Equal(t, http.StatusOK, code)
	require.Empty(t, tokensOf(userA.ID))
	require.Equal(t, []string{"device-token"}, tokensOf(userB.ID))

	code = send(http.MethodDelete, "/1/users/me/apns-location-tokens/device-token", accessTokenB, nil)
	require.Equal(t, http.StatusOK, code)
	require.Empty(t, tokensOf(userB.ID))

	code = send(http.MethodPost, "/1/users/me/apns-location-tokens", accessTokenA, []byte(`{}`))
	require.Equal(t, http.StatusBadRequest, code)
}
