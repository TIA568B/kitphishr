package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/ioutil"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/PuerkitoBio/goquery"
	termutil "github.com/andrew-d/go-termutil"
)

type PhishUrls struct {
	URL string `json:"url"`
}

type fetchFn func() ([]PhishUrls, error)

type Response struct {
	StatusCode    int64
	Body          []byte
	URL           string
	ContentLength int64
	ContentType   string
}

func NewResponse(httpresp *http.Response, url string) Response {
	var resp Response
	resp.StatusCode = int64(httpresp.StatusCode)

	if respbody, err := ioutil.ReadAll(httpresp.Body); err == nil {
		resp.Body = respbody
	}

	resp.URL = url
	return resp
}

// feedUA is the User-Agent sent to the phishing feeds.
const feedUA = "kitphishr/1.0"

// feedTimeout caps how long one feed may take, so a stalled feed
// can't stop kitphishr from scanning.
const feedTimeout = 120 * time.Second

type feed struct {
	name  string
	fetch fetchFn
}

/*
the phishing feeds kitphishr knows about. to add a source, write
a fetch function and add it here with a short name for -feeds
*/
var allFeeds = []feed{
	{"phishtank", getPhishTankURLs},
	{"openphish", getOpenPhishURLs},
	{"github", getNewLinksToday},
	{"phishstats", getPhishStatsInfo},
}

func feedNames() []string {
	names := make([]string, 0, len(allFeeds))
	for _, f := range allFeeds {
		names = append(names, f.name)
	}
	return names
}

/*
turn a comma separated list of feed names (from -feeds) into feeds.
an empty list or "all" selects every feed
*/
func SelectFeeds(list string) ([]feed, error) {
	list = strings.TrimSpace(strings.ToLower(list))
	if list == "" || list == "all" {
		return allFeeds, nil
	}

	var out []feed
	chosen := make(map[string]bool)
	for _, name := range strings.Split(list, ",") {
		name = strings.TrimSpace(name)
		if name == "" || chosen[name] {
			continue
		}
		found := false
		for _, f := range allFeeds {
			if f.name == name {
				out = append(out, f)
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("unknown feed %q (choose from: %s)", name, strings.Join(feedNames(), ", "))
		}
		chosen[name] = true
	}
	if len(out) == 0 {
		return nil, errors.New("no feeds selected")
	}
	return out, nil
}

/*
GET a feed with a timeout and our user-agent, and make sure it
answered 200 OK. the caller must close the body
*/
func fetchFeed(feedURL string) (*http.Response, error) {
	client := &http.Client{Timeout: feedTimeout}

	req, err := http.NewRequest("GET", feedURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", feedUA)

	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		return nil, fmt.Errorf("HTTP %d", res.StatusCode)
	}
	return res, nil
}

/*
fetch the given feeds in parallel. a feed that fails is reported
(with -v) and skipped; an error is returned only if no feed gave
any urls
*/
func GetPhishURLsFromManyFeeds(feeds []feed) ([]PhishUrls, error) {

	type result struct {
		name string
		urls []PhishUrls
		err  error
	}

	results := make(chan result)

	var wg sync.WaitGroup
	for _, f := range feeds {
		wg.Add(1)
		go func(f feed) {
			defer wg.Done()
			urls, err := f.fetch()
			results <- result{f.name, urls, err}
		}(f)
	}

	go func() {
		wg.Wait()
		close(results)
	}()

	out := make([]PhishUrls, 0)
	var failed []string

	for r := range results {
		if r.err != nil {
			failed = append(failed, r.name)
			if verbose {
				fmt.Fprintf(os.Stderr, "feed %s failed, skipping it: %s\n", r.name, r.err)
			}
			continue
		}
		if verbose {
			fmt.Fprintf(os.Stderr, "feed %s gave %d urls\n", r.name, len(r.urls))
		}
		for _, u := range r.urls {
			if u.URL != "" {
				out = append(out, PhishUrls{URL: u.URL})
			}
		}
	}

	if len(out) == 0 {
		if len(failed) > 0 {
			return out, fmt.Errorf("no urls from any feed (failed: %s)", strings.Join(failed, ", "))
		}
		return out, errors.New("no urls from any feed")
	}

	return out, nil
}

// read a feed that lists one url per line
func getLineFeed(feedURL string) ([]PhishUrls, error) {

	res, err := fetchFeed(feedURL)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	out := make([]PhishUrls, 0)
	sc := bufio.NewScanner(res.Body)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, PhishUrls{URL: line})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func getOpenPhishURLs() ([]PhishUrls, error) {
	return getLineFeed("https://openphish.com/feed.txt")
}

func getNewLinksToday() ([]PhishUrls, error) {
	return getLineFeed("https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-NEW-today.txt")
}

func getPhishTankURLs() ([]PhishUrls, error) {

	phishfeed := "http://data.phishtank.com/data/online-valid.json"

	apiKey := os.Getenv("PT_API_KEY")
	if apiKey != "" {
		phishfeed = fmt.Sprintf("http://data.phishtank.com/data/%s/online-valid.json", apiKey)
	}

	res, err := fetchFeed(phishfeed)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	var urls []PhishUrls
	if err := json.NewDecoder(res.Body).Decode(&urls); err != nil {
		return nil, err
	}
	return urls, nil
}

func getPhishStatsInfo() ([]PhishUrls, error) {

	res, err := fetchFeed("https://phishstats.info/phish_score.csv")
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	reader := csv.NewReader(res.Body)
	reader.Comma = ','
	reader.Comment = '#'
	reader.FieldsPerRecord = -1 // rows may vary in length
	reader.LazyQuotes = true

	out := make([]PhishUrls, 0)
	for {
		row, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			// skip a malformed row rather than lose the whole feed
			if _, ok := err.(*csv.ParseError); ok {
				continue
			}
			return nil, err
		}
		// the url is the third column; skip rows that don't have one
		if len(row) < 3 {
			continue
		}
		u := strings.TrimSpace(row[2])
		if u == "" {
			continue
		}
		out = append(out, PhishUrls{URL: u})
	}
	return out, nil
}

/*
get a list of urls either from the user
piping into this program, or fetch the latest
phishing urls from phishtank
*/
func GetUserInput(feeds []feed) ([]PhishUrls, error) {

	var urls []PhishUrls

	// if nothing on stdin, default getting input from phishtank
	if termutil.Isatty(os.Stdin.Fd()) {

		phishfeeds, err := GetPhishURLsFromManyFeeds(feeds)
		if err != nil {
			return urls, err
		}
		urls = phishfeeds

	} else {

		// if we do have stdin input, process that instead
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			urls = append(urls, PhishUrls{URL: sc.Text()})
		}
	}

	return urls, nil

}

/*
iterate through the paths of each url to generate
a target list...e.g.

	http://example.com/foo/bar
	http://example.com/foo/bar.zip
	http://example.com/foo/
	http://example.com/foo.zip
	http://example.com/
*/
func GenerateTargets(urls []PhishUrls) chan string {

	_urls := make(chan string, 1)

	go func() {

		seen := make(map[string]bool)

		for _, row := range urls {
			myurl := row.URL

			// parse the url
			u, err := url.Parse(myurl)
			if err != nil {
				continue
			}
			// split the paths from the parsed url
			paths := strings.Split(u.Path, "/")

			// iterate over the paths slice to traverse and send to urls channel
			for i := 0; i < len(paths); i++ {
				_path := paths[:len(paths)-i]
				tmp_url := u.Scheme + "://" + u.Host + strings.Join(_path, "/")

				// if we've seen the url already, keep moving
				if _, ok := seen[tmp_url]; ok {
					continue
				}

				// add to seen
				seen[tmp_url] = true

				// feed the _urls channels
				_urls <- tmp_url

				// guess zip path and send to targets
				zipurl := tmp_url + ".zip"

				// ignore http://example.com/.zip and http://example.com.zip
				if strings.HasSuffix(zipurl, "/.zip") || strings.Count(zipurl, "/") < 3 {
					continue
				}

				// feed the _urls channels
				_urls <- zipurl
			}
		}
		close(_urls)
	}()

	return _urls
}

/*
parse the response to see if we've hit an open dir
if we have, then look for hrefs that are zips
*/
func ZipFromDir(resp Response) ([]string, error) {

	var zip_href []string

	// read body for hrefs
	data := bytes.NewReader(resp.Body)
	doc, err := goquery.NewDocumentFromReader(data)
	if err != nil {
		return nil, err
	}

	title := doc.Find("title").Text()

	if strings.Contains(title, "Index of /") {

		// iterate over each href and look for all zips
		doc.Find("a").Each(func(i int, s *goquery.Selection) {

			found_href, ok := s.Attr("href")

			if ok && strings.Contains(found_href, ".zip") {
				zip_href = append(zip_href, found_href)
			}
		})

	}

	// return slice of zip hrefs
	return zip_href, nil
}

/*
make an http client
allow redirects
skip ssl warnings
set some timeouts
*/
func MakeClient() *http.Client {

	proxyURL := http.ProxyFromEnvironment

	var tr = &http.Transport{
		Proxy:           proxyURL,
		MaxConnsPerHost: 50,
		// DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			Renegotiation:      tls.RenegotiateOnceAsClient,
		},
		DialContext: (&net.Dialer{
			Timeout:   time.Second * time.Duration(to),
			DualStack: true,
		}).DialContext,
	}

	client := &http.Client{
		Transport: tr,
		Timeout:   time.Second * time.Duration(to),
	}

	return client

}

/*
peform a GET against the target URL
return the response
*/
func AttemptTarget(client *http.Client, url string) (Response, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return Response{}, err
	}

	req.Header.Set("User-Agent", ua)
	req.Header.Add("Connection", "close")
	req.Close = true

	httpresp, err := client.Do(req)
	if err != nil {
		return Response{}, err
	}

	defer httpresp.Body.Close()

	resp := NewResponse(httpresp, url)

	resp.ContentLength = httpresp.ContentLength
	resp.ContentType = httpresp.Header.Get("Content-Type")

	return resp, nil

}

/*
saves the resp.body to a file
uses the url as the basis for the filename
*/
func (r Response) SaveResponse() (string, error) {
	/*

		Save the response content to a file, using the hostname
		as the basis for a filename, but replacing weird chars
		and truncating longer filenames.

		TODO
		have option to overwrite existing files?
	*/

	// skip if content is empty
	content := r.Body
	if len(content) < 1 {
		return "", errors.New("The file was empty")
	}

	// generate a clean filename by dropping all non alphanumeric chars
	// but do allow dots, so we at least get the file ext
	reg, err := regexp.Compile("[^a-zA-Z0-9.]+")
	if err != nil {
		return "", err
	}
	filename := reg.ReplaceAllString(r.URL, "")

	parts := []string{defaultOutputDir}
	parts = append(parts, filename)
	p := path.Join(parts...)

	// truncate filename if it's too long
	// usually MAX is 255 chars
	if len(p) >= 255 {
		diff := len(p) - 255
		p = p[:100] + p[100+diff:]
	}

	// if file exists, return with an error
	// else write it
	if fileExists(p) {
		return "", errors.New("File already exists")
	} else {
		err := ioutil.WriteFile(p, content, 0640)
		if err != nil {
			return "", err
		}
	}
	return filename, nil
}

func fileExists(filename string) bool {
	info, err := os.Stat(filename)
	if os.IsNotExist(err) {
		return false
	}
	return !info.IsDir()
}
