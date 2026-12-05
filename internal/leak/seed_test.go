// SPDX-License-Identifier: AGPL-3.0-only

package leak

import (
	"strings"
	"testing"
)

// TestPasswordNeverStartsWithQuote: fixtures write passwords unquoted into
// dotenv files, where a leading quote or # makes the line ambiguous.
func TestPasswordNeverStartsWithQuote(t *testing.T) {
	for range 2000 {
		p := password(20)
		if strings.ContainsRune(`"'`+"`#", rune(p[0])) {
			t.Fatalf("password %q starts with %q", p, p[0])
		}
		if !strings.Contains(p, `"`) || !strings.Contains(p, `\`) {
			t.Fatalf("password %q lost its quote or backslash", p)
		}
	}
}
