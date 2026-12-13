package sqlite

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLocationTokens(t *testing.T) {
	t.Parallel()

	db := newDB(t)

	// insert two tokens for the user
	tokens := []string{"token-a", "token-b"}
	user1 := int64(1)
	for _, token := range tokens {
		err := db.UpsertAPNSLocationToken(t.Context(), token, user1)
		require.NoError(t, err)
	}

	// make sure all the tokens are present
	actualTokens, err := db.APNSLocationTokensRaw(user1)
	require.NoError(t, err)
	require.ElementsMatch(t, tokens, actualTokens)

	// delete token-a
	err = db.DeleteAPNSLocationToken(t.Context(), "token-a")
	require.NoError(t, err)

	// only token-b should be present
	actualTokens, err = db.APNSLocationTokensRaw(user1)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"token-b"}, actualTokens)

	// change the user associated with the remaining token
	err = db.UpsertAPNSLocationToken(t.Context(), "token-b", 2)
	require.NoError(t, err)

	// make sure the token is associated with user 2
	actualTokens, err = db.APNSLocationTokensRaw(2)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"token-b"}, actualTokens)

	// and that user 1 has no tokens
	actualTokens, err = db.APNSLocationTokensRaw(user1)
	require.NoError(t, err)
	require.Empty(t, actualTokens)

	// give user 2 a second token, so deleting one shows the other stays
	err = db.UpsertAPNSLocationToken(t.Context(), "token-c", 2)
	require.NoError(t, err)

	// deleting with the wrong user id leaves the token alone
	err = db.DeleteAPNSLocationTokenOfUser(t.Context(), user1, "token-b")
	require.NoError(t, err)
	actualTokens, err = db.APNSLocationTokensRaw(2)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"token-b", "token-c"}, actualTokens)

	// delete the token with the user id restriction
	err = db.DeleteAPNSLocationTokenOfUser(t.Context(), 2, "token-b")
	require.NoError(t, err)

	// only the other token is left
	actualTokens, err = db.APNSLocationTokensRaw(2)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"token-c"}, actualTokens)
}
