package handler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/webappsgo/cassocial/src/server/model"
	"github.com/webappsgo/cassocial/src/server/store"
)

func accountIDJSON(db *store.DB, kind, id string) (any, error) {
	return db.AccountIDArg(kind, id)
}

func decodeAccountIDJSON(db *store.DB, kind string, raw json.RawMessage) (string, error) {
	keyType, err := db.AccountKeyType(kind)
	if err != nil {
		return "", err
	}
	if keyType == store.AccountKeyText {
		var id string
		if err := json.Unmarshal(raw, &id); err != nil || id == "" {
			return "", store.ErrInvalidAccountID
		}
		return id, nil
	}
	var number json.Number
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&number); err != nil {
		return "", store.ErrInvalidAccountID
	}
	id, err := strconv.ParseInt(number.String(), 10, 64)
	if err != nil || id <= 0 {
		return "", store.ErrInvalidAccountID
	}
	return strconv.FormatInt(id, 10), nil
}

func profileJSON(db *store.DB, profile *model.Profile) (map[string]any, error) {
	encoded, err := json.Marshal(profile)
	if err != nil {
		return nil, fmt.Errorf("encode profile response: %w", err)
	}
	var response map[string]any
	if err := json.Unmarshal(encoded, &response); err != nil {
		return nil, fmt.Errorf("decode profile response: %w", err)
	}
	response["user_id"], err = accountIDJSON(db, "user", profile.UserID)
	if err != nil {
		return nil, err
	}
	return response, nil
}

func userJSON(db *store.DB, user *model.User) (map[string]any, error) {
	return accountUserJSON(db, "user", user)
}

func accountUserJSON(db *store.DB, kind string, user *model.User) (map[string]any, error) {
	return accountRecordJSON(db, kind, user.ID, user.SanitizeForJSON())
}

func accountRecordJSON(db *store.DB, kind, id string, record any) (map[string]any, error) {
	encoded, err := json.Marshal(record)
	if err != nil {
		return nil, fmt.Errorf("encode user response: %w", err)
	}
	var response map[string]any
	if err := json.Unmarshal(encoded, &response); err != nil {
		return nil, fmt.Errorf("decode user response: %w", err)
	}
	response["id"], err = accountIDJSON(db, kind, id)
	if err != nil {
		return nil, err
	}
	return response, nil
}
