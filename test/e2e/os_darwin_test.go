package e2e

// wantGroupHint is what a reader outside the daemon's group is told on macOS.
const wantGroupHint = `add your user to group "_orangebox" (sudo dseditgroup -o edit -a $USER -t user _orangebox) and log in again`
