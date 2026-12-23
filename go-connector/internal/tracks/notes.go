package tracks

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path"
	"strings"
)

// writeNotes journals the activity and excerpt as one operation. If only one
// file lands before interruption, the action is UNKNOWN and neither is replayed.
func (e *Engine) writeNotes(ctx context.Context, c Caller, r Route, j *Jail, notes []Note) (any, error) {
	if len(notes) == 0 || len(notes) > 2 {
		return nil, errors.New("invalid note plan")
	}
	type addition struct {
		rel    string
		before image
		data   []byte
	}
	var additions []addition
	var changes []Change
	var parents []string
	seen := map[string]bool{}
	for _, note := range notes {
		rel, err := e.target(ctx, c, r, note.Path)
		if err != nil {
			return nil, err
		}
		var before image
		parentMissing := false
		if note.Append && path.Dir(rel) != "." {
			var full string
			for part := range strings.SplitSeq(path.Dir(rel), "/") {
				full = path.Join(full, part)
				info, err := j.LstatDirect(full)
				switch {
				case errors.Is(err, os.ErrNotExist):
					parentMissing = true
					if !seen[full] {
						seen[full] = true
						parents = append(parents, full)
						changes = append(changes, Change{Target: Target{r, full}})
					}
				case err != nil:
					return nil, err
				case !info.IsDir():
					return nil, errors.New("note parent is not a directory")
				}
			}
		}
		if !parentMissing {
			before, err = snapshot(ctx, j, rel)
			if err != nil {
				return nil, err
			}
		}
		data := note.Content
		if note.Append {
			data = append(bytes.Clone(before.data), data...)
		}
		if len(data) > maxFile {
			return nil, errors.New("note exceeds mutation byte limit")
		}
		additions = append(additions, addition{rel, before, data})
		changes = append(changes, Change{Target: Target{r, rel}, Before: before.digest(), After: digest(data), Preimage: before.data})
	}
	return e.effect(ctx, c, changes, func() (any, error) {
		for _, add := range additions {
			if _, err := e.target(ctx, c, r, add.rel); err != nil {
				return nil, err
			}
		}
		if err := makeParents(ctx, j, parents); err != nil {
			return nil, err
		}
		for _, add := range additions {
			if _, err := e.target(ctx, c, r, add.rel); err != nil {
				return nil, err
			}
			if err := replace(ctx, j, add.rel, add.before, add.data); err != nil {
				// Parent folders or earlier notes may already exist: keep the
				// conservative unknown outcome for a note set.
				if IsNotApplied(err) {
					return nil, errors.Unwrap(err)
				}
				return nil, err
			}
		}
		first := additions[0]
		return fileResult(first.rel, first.data), nil
	})
}
