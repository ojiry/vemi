package main

import (
	"context"
	"fmt"
	"os"

	"github.com/ojiry/vemi/internal/secrets"
)

func main() {
	if err := secrets.ScanRepository(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, "Secret scan blocked. Check gitleaks >=8.30.0, full Git history, and findings locally.")
		os.Exit(1)
	}
	fmt.Println("Secret scan passed for local refs/reflogs, index, and tracked/unignored files.")
}
