package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/orangeboyChen/mail-mcp/internal/gateway"
)

type Confirmation struct {
	ID, State, Result string
	Created           time.Time
}

func (s *Store) Preview(ctx context.Context, id gateway.Identity, account, key string, digest, request []byte) (Confirmation, error) {
	c := Confirmation{ID: key}
	err := s.Pool.QueryRow(ctx, `INSERT INTO mail_mcp_confirmations(id,principal,grant_id,account,input_hash,request_hash)
	VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(id) DO UPDATE SET id=excluded.id
	WHERE mail_mcp_confirmations.input_hash=excluded.input_hash AND mail_mcp_confirmations.grant_id=excluded.grant_id
	RETURNING state,result_id,created`, key, id.Principal, id.Grant, account, digest, request).Scan(&c.State, &c.Result, &c.Created)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, errors.New("idempotency key already used for a different operation")
	}
	return c, err
}

func (s *Store) Claim(ctx context.Context, id gateway.Identity, account, key string, digest []byte) (Confirmation, bool, error) {
	c := Confirmation{ID: key}
	err := s.Pool.QueryRow(ctx, `UPDATE mail_mcp_confirmations SET state='uncertain'
	WHERE id=$1 AND principal=$2 AND grant_id=$3 AND account=$4 AND input_hash=$5 AND state='pending' AND expires>clock_timestamp()
	RETURNING state,result_id,created`, key, id.Principal, id.Grant, account, digest).Scan(&c.State, &c.Result, &c.Created)
	if !errors.Is(err, pgx.ErrNoRows) {
		return c, err == nil, err
	}
	err = s.Pool.QueryRow(ctx, `SELECT state,result_id,created FROM mail_mcp_confirmations
	WHERE id=$1 AND principal=$2 AND grant_id=$3 AND account=$4 AND input_hash=$5 AND state<>'pending'`,
		key, id.Principal, id.Grant, account, digest).Scan(&c.State, &c.Result, &c.Created)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, false, errors.New("confirmation is invalid, expired, or does not match the operation")
	}
	return c, false, err
}

func (s *Store) Complete(ctx context.Context, key, state, result string) error {
	_, err := s.Pool.Exec(ctx, "UPDATE mail_mcp_confirmations SET state=$2,result_id=$3 WHERE id=$1 AND state='uncertain'", key, state, result)
	return err
}

func (s *Store) ConfirmationStatus(ctx context.Context, id gateway.Identity, account, key string, digest []byte) (Confirmation, error) {
	c := Confirmation{ID: key}
	err := s.Pool.QueryRow(ctx, `SELECT state,result_id,created FROM mail_mcp_confirmations
	WHERE id=$1 AND principal=$2 AND grant_id=$3 AND account=$4 AND request_hash=$5
	AND (state<>'pending' OR expires>clock_timestamp())`, key, id.Principal, id.Grant, account, digest).Scan(&c.State, &c.Result, &c.Created)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, errors.New("confirmation is invalid, expired, or does not match the operation")
	}
	return c, err
}
