package pricing

// Total returns the extended price for the requested quantity.
func Total(unitPrice, quantity int) int {
	return unitPrice * quantity
}
