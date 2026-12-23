package msgengine

import (
	"context"
)

// Observations records, per row, the last time a prepared inbox, wait or
// digest result left the Connector. It is metadata only: delivery and
// consumption are unconfirmed.
type Observations interface {
	Record(ctx context.Context, row string) error
	Read(ctx context.Context, rows []string) map[string]string
}
