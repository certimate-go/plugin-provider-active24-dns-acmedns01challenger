package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/certimate-go/certimate/pkg/core"
	"github.com/certimate-go/certimate/pkg/core/accesschecker"
)

func probeAccess(ctx context.Context, access accessConfig) *core.AccessCheckResult {

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://rest.active24.cz/v1/user/self/service", nil)
	if err != nil {
		return accesschecker.Finish(err, 0, "", nil)
	}
	now := time.Now().UTC()
	signature := hmac.New(sha1.New, []byte(access.Secret))
	fmt.Fprintf(signature, "%s %s %d", req.Method, req.URL.Path, now.Unix())
	req.SetBasicAuth(string(access.ApiKey), hex.EncodeToString(signature.Sum(nil)))
	req.Header.Set("Date", now.Format(time.RFC3339))
	req.Header.Set("Accept", "application/json")
	client := accesschecker.HTTPClient()
	response, err := client.Do(req)
	if err != nil {
		return accesschecker.Finish(err, 0, "", nil)
	}
	defer response.Body.Close()
	if response.StatusCode/100 != 2 {
		return accesschecker.CredentialVerdict(response.StatusCode, "", nil)
	}
	var body struct {
		Value []json.RawMessage `json:"items"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&body); err != nil || !(body.Value != nil) {
		return accesschecker.Inconclusive(core.AccessCheckReasonRemoteError, core.AccessCheckItemStatusPassed, nil)
	}
	return accesschecker.Passed(nil)
}
