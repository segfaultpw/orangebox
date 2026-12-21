package cli

// daemonAccount is the user and group orangeboxd runs as.
const daemonAccount = "orangebox"

// groupAddUser is the command that adds the user who reads it to the
// daemon's group.
const groupAddUser = "sudo usermod -aG orangebox $USER"

// groupAddCommand is the command that adds user to the daemon's group.
func groupAddCommand(user string) string {
	return "sudo usermod -aG " + daemonAccount + " " + user
}
