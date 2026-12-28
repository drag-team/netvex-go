package protocol

import (
	"errors"
	"syscall"
)

// winsock maps socket errors to the portable values used for classification. The
// syscall package defines those values on Windows, but the system never returns them.
var winsock = map[syscall.Errno]syscall.Errno{
	10024: syscall.EMFILE,
	10048: syscall.EADDRNOTAVAIL, // connecting without a free local port
	10049: syscall.EADDRNOTAVAIL,
	10051: syscall.ENETUNREACH,
	10053: syscall.ECONNRESET, // aborted by the local stack
	10054: syscall.ECONNRESET,
	10055: syscall.ENOBUFS,
	10060: syscall.ETIMEDOUT,
	10061: syscall.ECONNREFUSED,
	10065: syscall.EHOSTUNREACH,
}

func socketError(err error) error {
	var number syscall.Errno
	if errors.As(err, &number) {
		if portable, known := winsock[number]; known {
			return portable
		}
	}
	return err
}
