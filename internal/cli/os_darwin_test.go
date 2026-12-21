package cli

// What the messages say on macOS, spelled out so that the tests pin the
// text and not the constants it is built from.
const (
	wantAccount   = "_orangebox"
	wantGroupHint = `add your user to group "_orangebox" (sudo dseditgroup -o edit -a $USER -t user _orangebox) and log in again`
)

func wantGroupAdd(user string) string {
	return "sudo dseditgroup -o edit -a " + user + " -t user _orangebox"
}
