package e2e

// wantGroupHint is what a reader outside the daemon's group is told on Linux.
const wantGroupHint = `add your user to group "orangebox" (sudo usermod -aG orangebox $USER) and log in again`
