package transport

import (
	"encoding/json"
	"io"
	"net/http"
)

// Transport end codes (the Kotlin `TransportCodes`): why a connection or Noise session ended. They stay on this
// device; the wire carries only the codes.
const (
	CodeNoPath        = "no_path"
	CodeOffline       = "offline"
	CodeRelayCap      = "relay_cap"
	CodeRelayBusy     = "relay_busy"
	CodePlanRequired  = "plan_required"
	CodeHeartbeat     = "heartbeat"
	CodeNetwork       = "network"
	CodeCarrierClosed = "carrier_closed"
	CodeGoAway        = "goaway"
	CodeOverdue       = "overdue"
	CodeLocal         = "local"
)

// ReadAPIError reads the error body of a refused request: its code and retryAfterMs (0 when absent).
func ReadAPIError(resp *http.Response) (code string, retryAfterMs int64) {
	if resp == nil || resp.Body == nil {
		return "", 0
	}
	var body struct {
		Error struct {
			Code         string `json:"code"`
			RetryAfterMs int64  `json:"retryAfterMs"`
		} `json:"error"`
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if json.Unmarshal(b, &body) != nil {
		return "", 0
	}
	return body.Error.Code, body.Error.RetryAfterMs
}

func apiCode(resp *http.Response) string {
	code, _ := ReadAPIError(resp)
	return code
}
