package tracks

import (
	"context"
	"os"
	"time"
)

// putTimeout leaves room for a large upload on a slow disk.
const putTimeout = time.Minute

func (e *Engine) folderRoute(folder, verb string) (Route, error) {
	route := e.routes[folder+"_"+verb]
	if route.Track == "" { // no such folder, or the fs_ alias
		return route, e.unknownTrack()
	}
	return route, nil
}

// Open opens one file for a download, after the checks of read_binary. The
// caller closes it.
func (e *Engine) Open(ctx context.Context, folder, input string) (*os.File, error) {
	route, err := e.folderRoute(folder, "read_binary")
	if err != nil {
		return nil, err
	}
	value, err := e.run(ctx, ioTimeout, route, func(ctx context.Context, op *operation) (any, error) {
		rel, _, err := op.existing(ctx, input)
		if err != nil {
			return nil, err
		}
		return op.jail.open(rel, false)
	})
	if err != nil {
		return nil, err
	}
	return value.(*os.File), nil
}

// CanPut runs the checks of Put on the path and the grant, and writes nothing.
func (e *Engine) CanPut(ctx context.Context, folder, input string) error {
	route, err := e.folderRoute(folder, "upload_file")
	if err != nil {
		return err
	}
	if err := e.cfg.Authorize(ctx, Target{Route: route}); err != nil {
		return err
	}
	_, err = (&operation{engine: e, route: route, track: e.tracks[folder]}).target(ctx, input)
	return err
}

// Put replaces one file with data, as upload_file does.
func (e *Engine) Put(ctx context.Context, folder, input string, data []byte, expected *string) (any, error) {
	route, err := e.folderRoute(folder, "upload_file")
	if err != nil {
		return nil, err
	}
	return e.run(ctx, putTimeout, route, func(ctx context.Context, op *operation) (any, error) {
		return op.put(ctx, input, expected, true, func(image) ([]byte, error) { return data, nil })
	})
}
