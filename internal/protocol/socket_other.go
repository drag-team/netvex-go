//go:build !windows

package protocol

func socketError(err error) error { return err }
