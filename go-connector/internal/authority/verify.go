package authority

import (
	"time"
)

// Session entries are keyed by the SHA-256 of the opaque MCP session ID.
// Sessions never replace bearer authentication.
type Session struct {
	Subject    string    `json:"subject"`
	KeyID      string    `json:"key_id"`
	Audience   string    `json:"audience"`
	Generation uint64    `json:"generation"`
	Expires    time.Time `json:"expires_at"`
	Revoked    bool      `json:"revoked"`
}
