package cli

// What the messages say on Linux, spelled out so that the tests pin the
// text and not the constants it is built from.
const (
	wantAccount   = "orangebox"
	wantGroupHint = `add your user to group "orangebox" (sudo usermod -aG orangebox $USER) and log in again`
)

func wantGroupAdd(user string) string { return "sudo usermod -aG orangebox " + user }
