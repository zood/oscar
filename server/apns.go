package main

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/gorilla/mux"
	"github.com/rs/zerolog/log"
	"github.com/sideshow/apns2"
	"github.com/sideshow/apns2/token"
	"zood.dev/oscar/sqlite"
)

var apnsClient *apns2.Client

type apsPayload struct {
	APS struct {
		ContentAvailable int `json:"content-available"`
	} `json:"aps"`
	Data interface{} `json:"data"`
}

func createAPNSClient(p8Path, keyID, teamID string, production bool) error {
	key, err := token.AuthKeyFromFile(p8Path)
	if err != nil {
		return err
	}
	token := &token.Token{
		AuthKey: key,
		KeyID:   keyID,
		TeamID:  teamID,
	}

	apnsClient = apns2.NewTokenClient(token)
	if production {
		apnsClient.Production()
	} else {
		apnsClient.Development()
	}

	return nil
}

func (api httpAPI) addAPNSToken(w http.ResponseWriter, r *http.Request) {
	userID := userIDFromContext(r.Context())

	body := struct {
		Token string `json:"token"`
	}{}
	err := json.NewDecoder(r.Body).Decode(&body)
	if err != nil {
		sendBadReq(w, "unable to decode body: "+err.Error())
		return
	}

	if len(body.Token) == 0 {
		sendBadReq(w, "missing 'token' field")
		return
	}

	// check if we already have this token in the db, and that it's associated with this user
	atr, err := api.db.APNSToken(body.Token)
	if err != nil {
		sendInternalErr(w, err)
		return
	}
	if atr == nil {
		// insert the token, then return
		err = api.db.InsertAPNSToken(userID, body.Token)
		if err != nil {
			sendInternalErr(w, err)
		}
		return
	}

	// There was a row in there already.
	// You'd think we could just stop here, but no. :-/ We have to handle
	// the case where a user logs out on their device and somebody else
	// logs in. The device token will still be the same, so we need to make sure
	// the user_id and device token are always in sync.
	if atr.UserID == userID {
		sendSuccess(w, nil)
		return
	}

	err = api.db.UpdateUserIDOfAPNSToken(userID, body.Token)
	if err != nil {
		sendInternalErr(w, err)
		return
	}
	sendSuccess(w, nil)
}

func (api httpAPI) deleteAPNSLocationToken(w http.ResponseWriter, r *http.Request) {
	userID := userIDFromContext(r.Context())

	token := mux.Vars(r)["token"]

	err := api.db.DeleteAPNSLocationTokenOfUser(r.Context(), userID, token)
	if err != nil {
		sendInternalErr(w, err)
		return
	}

	sendSuccess(w, nil)
}

func (api httpAPI) deleteAPNSToken(w http.ResponseWriter, r *http.Request) {
	userID := userIDFromContext(r.Context())

	token := mux.Vars(r)["token"]

	err := api.db.DeleteAPNSTokenOfUser(userID, token)
	if err != nil {
		sendInternalErr(w, err)
		return
	}

	sendSuccess(w, nil)
}

// upsertAPNSLocationToken handles POST /users/me/apns-location-tokens. It
// associates a location token with a user.
func (api httpAPI) upsertAPNSLocationToken(w http.ResponseWriter, r *http.Request) {
	body := struct {
		Token string `json:"token"`
	}{}
	err := json.NewDecoder(r.Body).Decode(&body)
	if err != nil {
		sendBadReq(w, "unable to decode body: "+err.Error())
		return
	}

	if len(body.Token) == 0 {
		sendBadReq(w, "missing 'token' field")
		return
	}

	userID := userIDFromContext(r.Context())
	if err := api.db.UpsertAPNSLocationToken(r.Context(), body.Token, userID); err != nil {
		sendInternalErr(w, err)
		return
	}

	sendSuccess(w, nil)
}

func sendAPNSMessage(db sqlite.DB, userID int64, payload interface{}) {
	tokens, err := db.APNSTokensRaw(userID)
	if err != nil {
		log.Err(err).Msg("db.APNSTokensRaw")
		return
	}

	if len(tokens) == 0 {
		return
	}
	n := &apns2.Notification{
		Topic:    "xyz.zood.michael",
		Priority: 5,
		PushType: apns2.PushTypeBackground,
	}
	ap := apsPayload{}
	ap.APS.ContentAvailable = 1
	ap.Data = payload
	n.Payload = ap

	for _, t := range tokens {
		n.DeviceToken = t
		resp, err := apnsClient.Push(n)
		if err != nil {
			log.Err(err).Int64("userId", userID).Str("token", t).Msg("pushing to APNS user")
			continue
		}
		if !resp.Sent() {
			if resp.Reason == apns2.ReasonUnregistered || resp.Reason == apns2.ReasonBadDeviceToken {
				// remove the token
				err = db.DeleteAPNSToken(t)
				if err != nil {
					log.Err(err).Msg("deleting an apns token")
				}
			} else {
				log.Error().Int64("userId", userID).Str("reason", resp.Reason).Msg("APNS push failure reason")
			}
		}
	}
}

// sendAPNSLocationPush sends payload as a location push to the user's iOS
// devices.
func sendAPNSLocationPush(db sqlite.DB, userID int64, payload interface{}) {
	tokens, err := db.APNSLocationTokensRaw(userID)
	if err != nil {
		log.Err(err).Msg("db.APNSLocationTokensRaw")
		return
	}

	if len(tokens) == 0 {
		return
	}
	n := &apns2.Notification{
		Topic:    "xyz.zood.michael.location-query",
		Priority: apns2.PriorityHigh,
		PushType: apns2.PushTypeLocation,
		Payload:  map[string]interface{}{"data": payload},
	}

	for _, t := range tokens {
		n.DeviceToken = t
		resp, err := apnsClient.Push(n)
		if err != nil {
			log.Err(err).Int64("userId", userID).Str("token", t).Msg("sending an APNS location push")
			continue
		}
		if !resp.Sent() {
			if resp.Reason == apns2.ReasonUnregistered || resp.Reason == apns2.ReasonBadDeviceToken {
				err = db.DeleteAPNSLocationToken(context.Background(), t)
				if err != nil {
					log.Err(err).Msg("deleting an apns location token")
				}
			} else {
				log.Error().Int64("userId", userID).Str("reason", resp.Reason).Msg("APNS location push failure reason")
			}
		}
	}
}
