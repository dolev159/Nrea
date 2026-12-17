package main

import (
	"fmt"
	"os"
	"strconv"
)

func main() {
	if len(os.Args) != 2 {
		os.Exit(2)
	}
	units, err := strconv.Atoi(os.Args[1])
	if err != nil || units < 1 || units > 500 {
		os.Exit(2)
	}
	price := 750 * units
	if units >= 25 {
		price -= price / 10
	}
	fmt.Println(price)
}
