package msgengine

import (
	"context"
	"sync"
	"time"
)

// If file metadata takes longer than stampTimeout, send without the stamp.
const stampTimeout = 15 * time.Second

// FileStat is the size and modified time a <track>_info read returns.
type FileStat struct {
	Exists   bool
	Size     int64
	Modified string
}

// Files is the file-track view a Links: block is stamped against.
type Files interface {
	Viewer() string
	CanRead(row, track, path string) bool
	Stat(ctx context.Context, track, path string) (FileStat, error)
}

func (e *Engine) viewer() string {
	if e.Files == nil {
		return ""
	}
	return e.Files.Viewer()
}

// linkRefs stamps and grant-checks the Links: block: refs per recipient row
// and advice per row. Nothing here may fail or delay the send.
func (e *Engine) linkRefs(ctx context.Context, sender string, rows []string, body string) (map[string][]any, map[string][]string) {
	found := links(body, e.Files.Viewer())
	if len(found) == 0 {
		return nil, nil
	}
	type key struct{ track, path string }
	readable := map[key]bool{}
	for _, l := range found {
		if e.Files.CanRead(sender, l.Track, l.Path) {
			readable[key{l.Track, l.Path}] = true
		}
	}
	sctx, cancel := context.WithTimeout(ctx, stampTimeout)
	defer cancel()
	stats := map[key]*FileStat{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	gate := make(chan struct{}, 4)
	for k := range readable {
		wg.Add(1)
		go func() {
			defer wg.Done()
			gate <- struct{}{}
			defer func() { <-gate }()
			if st, err := e.Files.Stat(sctx, k.track, k.path); err == nil {
				mu.Lock()
				stats[k] = &st
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	refs, notes := map[string][]any{}, map[string][]string{}
	for _, row := range rows {
		for _, l := range found {
			k := key{l.Track, l.Path}
			info := stats[k]
			ok := e.Files.CanRead(row, l.Track, l.Path)
			ref := map[string]any{"ref": l.Ref, "readable": ok, "exists": "UNKNOWN"}
			if info != nil {
				ref["exists"] = info.Exists
				if info.Exists {
					ref["size"], ref["modified"] = info.Size, info.Modified
				}
			}
			if v := e.viewer(); v != "" {
				if share, has := reverseShare(l.Track); has {
					ref["viewer_link"] = v + "/" + share + "/" + l.Path
				}
			}
			refs[row] = append(refs[row], ref)
			switch {
			case !readable[k]:
				notes[row] = append(notes[row], "not stamped, you cannot read it yourself: "+l.Ref)
			case !ok:
				notes[row] = append(notes[row], row+" cannot read this link: "+l.Ref)
			case ref["exists"] == false:
				notes[row] = append(notes[row], "link not found: "+l.Ref)
			case ref["exists"] == "UNKNOWN":
				notes[row] = append(notes[row], "link not stamped (file read stalled or failed): "+l.Ref)
			}
		}
	}
	return refs, notes
}

func reverseShare(track string) (string, bool) {
	for share, t := range viewerShare {
		if t == track {
			return share, true
		}
	}
	return "", false
}
