package notify

import "errors"

// NewDesktopSender returns the Sender that shows notifications on this
// system's desktop. The one for macOS is not written yet.
func NewDesktopSender() (Sender, error) {
	return nil, errors.New("desktop notifications are not implemented on macOS")
}
