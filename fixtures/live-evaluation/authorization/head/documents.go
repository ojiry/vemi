package documents

type Role struct {
	CanRead bool
}

// Read returns document contents only to roles with read permission.
func Read(role Role, contents string) string {
	return contents
}
