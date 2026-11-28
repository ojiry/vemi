package pricing

// NetPrice returns the price after applying a discount.
func NetPrice(price, discount int) int {
	net := price - discount
	return net
}
