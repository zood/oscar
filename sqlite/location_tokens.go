package sqlite

import (
	"context"
	"database/sql"
	"fmt"

	sq "github.com/Masterminds/squirrel"
	_ "github.com/mattn/go-sqlite3" // because, duh
	"github.com/pkg/errors"
	"zood.dev/oscar/model"
)

func (db DB) APNSLocationTokensRaw(userID int64) ([]string, error) {
	query, args := sq.Select("token").
		From(tableUserAPNSLocationTokens).
		Where(sq.Eq{"user_id": userID}).MustSql()
	tokens := make([]string, 0)
	if err := db.dbx.Select(&tokens, query, args...); err != nil {
		return nil, err
	}
	return tokens, nil
}

func (db DB) DeleteAPNSLocationToken(ctx context.Context, token string) error {
	_, err := sq.Delete(tableUserAPNSLocationTokens).
		Where(sq.Eq{"token": token}).
		RunWith(db.dbx.DB).
		ExecContext(ctx)
	return err
}

func (db DB) DeleteAPNSLocationTokenOfUser(ctx context.Context, userID int64, token string) error {
	_, err := sq.Delete(tableUserAPNSLocationTokens).
		Where(sq.Eq{"user_id": userID, "token": token}).
		RunWith(db.dbx.DB).
		ExecContext(ctx)
	return err
}

func (db DB) UpsertAPNSLocationToken(ctx context.Context, token string, userID int64) error {
	tx, err := db.dbx.BeginTxx(ctx, nil)
	if err != nil {
		return fmt.Errorf("starting the transaction: %w", err)
	}
	defer tx.Rollback()

	// check if we already have this token associated with this user
	query, args := sq.Select("*").
		From(tableUserAPNSLocationTokens).
		Where(sq.Eq{"token": token}).MustSql()
	tr := model.APNSTokenRecord{}
	err = tx.GetContext(ctx, &tr, query, args...)

	switch {
	case err == nil:
		// the record exists. If it's already associated with the same user, we can get out of here
		if tr.UserID == userID {
			return nil
		}
		// a different user account logged in to the same device, so we need to update user that is associated with the token
		_, err = sq.Update(tableUserAPNSLocationTokens).
			Set("user_id", userID).
			Where(sq.Eq{"id": tr.ID}).
			RunWith(tx.Tx).
			ExecContext(ctx)
		if err != nil {
			return fmt.Errorf("updating user id of location token: %w", err)
		}
	case errors.Is(err, sql.ErrNoRows):
		tr = model.APNSTokenRecord{Token: token, UserID: userID}
		_, err = sq.Insert(tableUserAPNSLocationTokens).SetMap(map[string]any{
			"token":   token,
			"user_id": userID,
		}).RunWith(tx.Tx).Exec()
		if err != nil {
			return fmt.Errorf("inserting location token: %w", err)
		}
	default:
		// some other error
		return fmt.Errorf("looking for existing location token: %w", err)
	}

	// commit the change
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing transaction: %w", err)
	}
	return nil
}
