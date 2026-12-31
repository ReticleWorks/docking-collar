package specengine

import "testing"

func TestMayReplace(t *testing.T) {
	for operation, want := range map[string]bool{
		"create_task": false, "add_task": false, "append_task": false,
		"create_or_update_task": true, "add_or_replace": true,
		"upsert_task": true, "append_or_upsert": true,
	} {
		route := RouteSpec{Effect: Write, Operation: operation}
		if got := route.MayReplace(); got != want {
			t.Errorf("%s: MayReplace() = %t, want %t", operation, got, want)
		}
	}
}
