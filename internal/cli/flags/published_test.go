package flags

import (
	"testing"
	"time"
)

func TestPublicationDateUpperBoundIncludesWholePeriod(t *testing.T) {
	for _, tc := range []struct{ value, want string }{
		{"2024-02-29", "2024-02-29T23:59:59.999999999Z"},
		{"2024-02", "2024-02-29T23:59:59.999999999Z"},
		{"2024", "2024-12-31T23:59:59.999999999Z"},
		{"2024-02-29T12:00:00Z", "2024-02-29T12:00:00Z"},
	} {
		for _, intent := range []string{"before", "asof"} {
			t.Run(tc.value+"/"+intent, func(t *testing.T) {
				got, err := parseFlexibleDate(tc.value, intent)
				if err != nil {
					t.Fatal(err)
				}
				if got.Format(time.RFC3339Nano) != tc.want {
					t.Fatalf("got %s, want %s", got.Format(time.RFC3339Nano), tc.want)
				}
			})
		}
	}
}
