//go:build !linux && !windows && !(darwin && !ios)

package rawlink

import "context"

func watchOSNetEvents(_ context.Context, _ chan<- NetChangeReason) error {
	return nil
}
