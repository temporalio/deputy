package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"
	scanv1 "github.com/temporalio/deputy/gen/deputy/scan/v1"
	"github.com/temporalio/deputy/gen/deputy/scan/v1/scanv1connect"
	"github.com/temporalio/deputy/internal/cache/disk"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestScanPublicationWindow(t *testing.T) {
	t.Cleanup(disk.SetBaseDirForTest(t.TempDir()))
	osv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/querybatch":
			_, _ = io.WriteString(w, `{"results":[{"vulns":[{"id":"CVE-2026-12345"}]}]}`)
		case "/v1/vulns/CVE-2026-12345":
			_, _ = io.WriteString(w, `{"id":"CVE-2026-12345","published":"2026-01-01T00:00:00Z","affected":[{"package":{"name":"dep","ecosystem":"npm"},"versions":["1.0.0"]}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer osv.Close()
	t.Setenv("DEPUTY_OSV_BASE_URL", osv.URL)
	_, handler := scanv1connect.NewScanServiceHandler(NewScanHandler(WithLocalMode()))
	rpc := httptest.NewServer(handler)
	defer rpc.Close()
	client := scanv1connect.NewScanServiceClient(rpc.Client(), rpc.URL)
	date := func(year int) *timestamppb.Timestamp {
		return timestamppb.New(time.Date(year, 1, 1, 0, 0, 0, 0, time.UTC))
	}
	for _, tc := range []struct {
		name          string
		before, after *timestamppb.Timestamp
		want          int
	}{
		{"unfiltered", nil, nil, 1},
		{"before", date(2000), nil, 0},
		{"after", nil, date(2030), 0},
		{"inclusive", date(2026), date(2026), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := &scanv1.ScanOptions{PublishedBefore: tc.before, PublishedAfter: tc.after, DisableFixVerification: true}
			check := func(response *scanv1.ScanResponse) {
				t.Helper()
				if response == nil {
					t.Fatal("missing result")
				}
				if len(response.Findings) != tc.want || int(response.Stats.GetTotal()) != tc.want {
					t.Fatalf("publication window ignored: findings=%d, total=%d, want %d", len(response.Findings), response.Stats.GetTotal(), tc.want)
				}
			}
			response, err := client.Scan(t.Context(), connect.NewRequest(&scanv1.ScanRequest{Target: "pkg:npm/dep@1.0.0", Options: opts}))
			if err != nil {
				t.Fatal(err)
			}
			check(response.Msg)
			stream, err := client.StreamScan(t.Context(), connect.NewRequest(&scanv1.StreamScanRequest{Target: "pkg:npm/dep@1.0.0", Options: opts}))
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			var final *scanv1.ScanResponse
			for stream.Receive() {
				if result := stream.Msg().GetResult(); result != nil {
					final = result
				}
			}
			if err := stream.Err(); err != nil {
				t.Fatal(err)
			}
			check(final)
		})
	}
}
