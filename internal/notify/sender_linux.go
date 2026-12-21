package notify

// NewDesktopSender returns the Sender that shows notifications on this
// system's desktop: the freedesktop notification service.
func NewDesktopSender() (Sender, error) { return NewDBusSender() }
