package tracks

import (
	"context"
	"encoding/json"
	"errors"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

func resolveLiveWriteSet(roots map[string]string, live LiveWritePaths) WriteSetResolver {
	return func(ctx context.Context, c Caller, namespace, verb string, raw json.RawMessage) (string, json.RawMessage, error) {
		grant, err := live(ctx, c)
		if err != nil || len(grant) == 0 {
			return "", nil, errors.New("write set unavailable")
		}
		if namespace != WriteSetNamespace(grant) {
			return "", nil, errors.New("write set changed")
		}
		var args map[string]json.RawMessage
		if json.Unmarshal(raw, &args) != nil || args == nil {
			return "", nil, errors.New("invalid write set arguments")
		}
		fields := []string{"path"}
		if verb == "move_file" {
			fields = []string{"source", "destination"}
		}
		track := ""
		for _, field := range fields {
			var target string
			if json.Unmarshal(args[field], &target) != nil || !filepath.IsAbs(target) ||
				strings.ContainsAny(target, "\\\x00") || slices.Contains(strings.Split(target, "/"), "..") {
				return "", nil, errors.New("write set paths must be confined absolute paths")
			}
			target = path.Clean(target)
			match, rel := "", ""
			for name, dir := range roots {
				if !filepath.IsAbs(dir) || !within(target, path.Clean(dir)) {
					continue
				}
				if match != "" {
					return "", nil, errors.New("ambiguous write set track")
				}
				match = name
				rel = strings.TrimPrefix(strings.TrimPrefix(target, path.Clean(dir)), "/")
			}
			if rel == "" || match == "" || track != "" && match != track || !slices.ContainsFunc(grant, func(base string) bool {
				return within(match+"/"+rel, base)
			}) {
				return "", nil, errors.New("path outside the live write set")
			}
			track = match
			args[field], _ = json.Marshal(rel)
		}
		out, err := json.Marshal(args)
		return track, out, err
	}
}
