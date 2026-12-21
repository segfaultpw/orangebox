package cli

// daemonAccount is the user and group orangeboxd runs as. System accounts
// on macOS start with an underscore.
const daemonAccount = "_orangebox"

// groupAddUser is the command that adds the user who reads it to the
// daemon's group.
const groupAddUser = "sudo dseditgroup -o edit -a $USER -t user _orangebox"

// groupAddCommand is the command that adds user to the daemon's group.
func groupAddCommand(user string) string {
	return "sudo dseditgroup -o edit -a " + user + " -t user " + daemonAccount
}
