package vault

// clearBytes securely clears sensitive data from memory
func clearBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
