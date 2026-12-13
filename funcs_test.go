package main

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// fakeFeeds answers feed requests from canned bodies, keyed by URL.
type fakeFeeds map[string]string

func (f fakeFeeds) RoundTrip(req *http.Request) (*http.Response, error) {
	body, ok := f[req.URL.String()]
	status := http.StatusOK
	if !ok {
		status = http.StatusNotFound
	}
	return &http.Response{
		StatusCode: status,
		Body:       io.NopCloser(strings.NewReader(body)),
		Header:     make(http.Header),
		Request:    req,
	}, nil
}

func withFakeFeeds(t *testing.T, f fakeFeeds) {
	t.Helper()
	old := http.DefaultTransport
	http.DefaultTransport = f
	t.Cleanup(func() { http.DefaultTransport = old })
}

func TestPhishStatsSkipsShortAndBadRows(t *testing.T) {
	withFakeFeeds(t, fakeFeeds{
		"https://phishstats.info/phish_score.csv": strings.Join([]string{
			"# comment line",
			`"2026-12-13","5.0","http://a.example/login","1.2.3.4"`,
			`"2026-12-13","5.0"`, // too short: used to panic
			``,
			`"2026-12-13","4.0","http://b.example/x"`,
			`"2026-12-13","4.0",""`, // empty url
		}, "\n"),
	})

	urls, err := getPhishStatsInfo()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(urls) != 2 || urls[0].URL != "http://a.example/login" || urls[1].URL != "http://b.example/x" {
		t.Fatalf("got %+v", urls)
	}
}

func TestLineFeedSkipsBlanksAndComments(t *testing.T) {
	withFakeFeeds(t, fakeFeeds{
		"https://openphish.com/feed.txt": "http://a.example/\n\n# note\n  http://b.example/  \n",
	})

	urls, err := getOpenPhishURLs()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(urls) != 2 || urls[1].URL != "http://b.example/" {
		t.Fatalf("got %+v", urls)
	}
}

func TestFeedNon200IsError(t *testing.T) {
	withFakeFeeds(t, fakeFeeds{}) // everything 404s
	if _, err := getOpenPhishURLs(); err == nil {
		t.Fatal("expected an error for HTTP 404")
	}
}

func TestManyFeedsSkipsFailures(t *testing.T) {
	withFakeFeeds(t, fakeFeeds{
		"https://openphish.com/feed.txt": "http://a.example/\n",
	})

	urls, err := GetPhishURLsFromManyFeeds(allFeeds)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(urls) != 1 {
		t.Fatalf("got %+v", urls)
	}
}

func TestManyFeedsAllFailIsError(t *testing.T) {
	withFakeFeeds(t, fakeFeeds{})
	if _, err := GetPhishURLsFromManyFeeds(allFeeds); err == nil {
		t.Fatal("expected an error when every feed fails")
	}
}

func TestSelectFeeds(t *testing.T) {
	for _, in := range []string{"", "all", " ALL "} {
		f, err := SelectFeeds(in)
		if err != nil || len(f) != len(allFeeds) {
			t.Fatalf("SelectFeeds(%q) = %d feeds, %v", in, len(f), err)
		}
	}

	f, err := SelectFeeds("openphish, github,openphish")
	if err != nil || len(f) != 2 || f[0].name != "openphish" || f[1].name != "github" {
		t.Fatalf("got %+v, %v", f, err)
	}

	if _, err := SelectFeeds("openphish,nope"); err == nil {
		t.Fatal("expected an error for an unknown feed")
	}
	if _, err := SelectFeeds(","); err == nil {
		t.Fatal("expected an error when no feed is named")
	}
}
