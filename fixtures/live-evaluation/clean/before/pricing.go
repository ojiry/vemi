package pricing

// NetPrice returns the price after applying a discount.
func NetPrice(price, discount int) int {
	return price - discount
}
