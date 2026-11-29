package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// ── Tool: search ──────────────────────────────────────────────────────────────
//
// The SDK's mcp.AddTool generic helper infers the JSON Schema from this
// struct's tags. `omitempty` makes a field optional in the inferred schema;
// fields without it are required. The `jsonschema:"..."` tag becomes the
// property's `description` in the schema.
//
// All numeric defaults and clamps are applied in the handler body, since the
// distinction between "absent" and "explicit zero" is not meaningful for our
// optional ints.

type searchInput struct {
	Query      string `json:"query"                jsonschema:"the search query"`
	NumResults int    `json:"num_results,omitempty" jsonschema:"number of results to return (default: 10, max: 20)"`
	Pageno     int    `json:"pageno,omitempty"      jsonschema:"page number, starting at 1 (default: 1)"`
	Categories string `json:"categories,omitempty"  jsonschema:"comma-separated SearXNG categories e.g. 'news', 'science', 'files', 'images' (default: general web)"`
	Language   string `json:"language,omitempty"    jsonschema:"language code e.g. 'en', 'de', or 'all' (default: all)"`
	TimeRange  string `json:"time_range,omitempty"  jsonschema:"filter by time: 'day', 'month', or 'year'"`
	Engines    string `json:"engines,omitempty"     jsonschema:"comma-separated engine names, e.g. 'wikipedia,github'; names also appear in each result's engine field; unknown names ignored (default: instance's engines)"`
	Safesearch int    `json:"safesearch,omitempty"  jsonschema:"safe search level: 0 = off, 1 = moderate, 2 = strict (default: 0)"`
}

// SearchResult is the parsed shape of a single SearXNG result entry.
//
// The Engines field is the list of backend engines that returned this URL.
// SearXNG already deduplicates across engines internally and exposes the
// aggregated list on each result; we pass it through so the consuming agent
// can weigh corroboration (a URL returned by three engines is a different
// signal than one returned by one). No scoring is applied on top — that is
// an editorial decision and is left to the agent.
type SearchResult struct {
	Title   string   `json:"title"`
	URL     string   `json:"url"`
	Snippet string   `json:"content"` // SearXNG uses "content" not "snippet"
	Engines []string `json:"engines,omitempty"`
}

// searxNGResponse is the subset of SearXNG's format=json body this relay
// reads.  Upstream builds it in searx/webutils.py:get_json_response, whose
// full key set is query, results, answers, corrections, infoboxes,
// suggestions and unresponsive_engines.
type searxNGResponse struct {
	Results []SearchResult `json:"results"`

	// UnresponsiveEngines names the backends that failed to answer this
	// query.  Upstream shape is a list of two-element arrays,
	// [engine_name, message] — Python tuples from get_translated_errors,
	// where the message is localised and gains a "Suspended: " prefix when
	// the engine is in cooldown.
	//
	// Kept as RawMessage and decoded separately rather than typed directly
	// as [][]string, because a strict decode here would fail the WHOLE
	// response if upstream ever changed this field's shape — turning a
	// diagnostic nicety into a total search outage.  Engine health is
	// metadata about the answer; it must never be able to take the answer
	// down with it.  parseUnresponsiveEngines degrades to "no engine
	// information" instead.
	UnresponsiveEngines json.RawMessage `json:"unresponsive_engines"`
}

// engineFailure is one backend that did not answer, as reported by SearXNG.
type engineFailure struct {
	Engine string
	Reason string
}

// parseUnresponsiveEngines decodes the unresponsive_engines field.  Returns
// nil for absent, empty, or unrecognised input — every failure mode here is
// "we learned nothing about engine health", never an error that propagates.
//
// Entries with fewer than two elements are skipped rather than padded: a
// shape we do not recognise is not something to guess at, and a half-parsed
// engine name in a log line is worse than its absence.
func parseUnresponsiveEngines(raw json.RawMessage) []engineFailure {
	if len(raw) == 0 {
		return nil
	}
	var pairs [][]string
	if err := json.Unmarshal(raw, &pairs); err != nil {
		return nil
	}
	out := make([]engineFailure, 0, len(pairs))
	for _, p := range pairs {
		if len(p) < 2 || p[0] == "" {
			continue
		}
		out = append(out, engineFailure{Engine: p[0], Reason: p[1]})
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// engineNames returns just the backend names, for the compact field of the
// degraded-search log line.
func engineNames(fs []engineFailure) []string {
	names := make([]string, 0, len(fs))
	for _, f := range fs {
		names = append(names, f.Engine)
	}
	return names
}

// engineFailureDetail renders "engine: reason" pairs for the verbose field of
// the same log line.  Two fields rather than one because they answer
// different questions: the names are what you alert on and group by, the
// reasons are what you read once the alert fires.
func engineFailureDetail(fs []engineFailure) []string {
	detail := make([]string, 0, len(fs))
	for _, f := range fs {
		detail = append(detail, f.Engine+": "+f.Reason)
	}
	return detail
}

func (s *Server) toolSearch(
	ctx context.Context,
	req *mcp.CallToolRequest,
	in searchInput,
) (*mcp.CallToolResult, any, error) {
	// Bind the session ID into the context once, so the search pipeline
	// below inherits full caller attribution without taking the request.
	ctx = withSessionID(ctx, sessionIDOf(ctx, req))
	// The verified OAuth token of *this* request, for the per-user SearXNG
	// token (searxng_user_token.go). Always bound, "" included.
	ctx = withVerifiedOAuthToken(ctx, oauthTokenFromRequest(req))
	lg := callerLogger(ctx)

	if in.Query == "" {
		return nil, nil, fmt.Errorf("query argument is required")
	}
	// A query is a way out for data too, if a weaker one: it reaches the
	// search engines SearXNG asks, not a host the attacker picked.  So a
	// query that looks like it carries a token is counted and logged, never
	// refused (provenance.go).
	if queryCarriesData(in.Query) {
		s.metrics.SearchQueriesFlagged.Add(1)
		lg.Warn("search query looks like it carries data", "query_chars", len(in.Query))
	}

	numResults := in.NumResults
	if numResults < 1 {
		numResults = 10
	} else if numResults > 20 {
		numResults = 20
	}

	pageno := in.Pageno
	if pageno < 1 {
		pageno = 1
	} else if pageno > 100 {
		pageno = 100
	}

	language := in.Language
	if language == "" {
		language = "all"
	}

	safesearch := in.Safesearch
	if safesearch < 0 {
		safesearch = 0
	} else if safesearch > 2 {
		safesearch = 2
	}

	// Normalize the engines list the same way config CSV values are
	// handled: trim entries, drop empties.  " Wikipedia, github " becomes
	// "wikipedia,github".  Lowercasing matters because SearXNG engine
	// names are lowercase identifiers and a case-mismatched name would be
	// silently ignored — the agent copied the name from a result's engine
	// field, but users typing by hand won't always match case.
	engines := strings.Join(parseCSV(strings.ToLower(in.Engines)), ",")

	searchStart := time.Now()
	results, err := s.search(ctx, in.Query, pageno, in.Categories, language, in.TimeRange, safesearch, engines)
	s.metrics.SearchDuration.Observe(time.Since(searchStart))
	if err != nil {
		s.metrics.SearchErrors.Add(1)
		lg.Error("search failed",
			"query", in.Query,
			"duration_ms", elapsedMillis(searchStart),
			"outcome", "error", "error", err)
		return nil, nil, err
	}
	s.metrics.SearchTotal.Add(1)

	// Truncate to the requested number of results.
	if len(results) > numResults {
		results = results[:numResults]
	}

	lg.Info("search completed",
		"query", in.Query, "page", pageno,
		"duration_ms", elapsedMillis(searchStart),
		"outcome", "ok",
		"results", len(results), "categories", in.Categories,
		"engines", engines)

	if len(results) == 0 {
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: "No results found."}},
		}, nil, nil
	}

	// Titles and snippets are page-supplied text, relayed by SearXNG from
	// whatever the result page said about itself, so they get the same
	// invisible-character stripping as a fetched body.  URLs are left
	// byte-exact.  One count for the whole response, since the response is
	// one fence.
	var removed removalCounts
	if !s.config.KeepInvisibleChars {
		for i := range results {
			var n int
			results[i].Title, n = stripInvisible(results[i].Title)
			removed.InvisibleChars += n
			results[i].Snippet, n = stripInvisible(results[i].Snippet)
			removed.InvisibleChars += n
		}
		if removed.InvisibleChars > 0 {
			s.metrics.InvisibleCharsRemoved.Add(int64(removed.InvisibleChars))
			lg.Info("invisible characters removed from search results",
				"query", in.Query,
				"invisible_chars", removed.InvisibleChars)
		}
	}

	var sb strings.Builder
	shown := make([]string, 0, len(results))
	for i, r := range results {
		shown = append(shown, r.URL)
		if i > 0 {
			sb.WriteString("\n---\n")
		}
		_, _ = fmt.Fprintf(&sb, "Title: %s\nURL: %s\nSnippet: %s\n", r.Title, r.URL, r.Snippet)
		if len(r.Engines) > 0 {
			_, _ = fmt.Fprintf(&sb, "Engines: %s\n", strings.Join(r.Engines, ", "))
		}
	}

	// Every result URL, and any address in a title or snippet, is now shown
	// to this caller and may be fetched (provenance.go).  Result URLs are
	// recorded as they are, not read back out of the text: the text scan stops
	// at characters such as "(" and "[", which a result URL may hold literally.
	s.rememberURLs(ctx, shown...)
	s.rememberText(ctx, sb.String())

	fenced, err := s.wrapFenceSanitised(sb.String(), FenceTypeContent, FenceUntrusted, s.config.SearxngURL, removed)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to wrap fence: %w", err)
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: fenced}},
	}, nil, nil
}

func (s *Server) search(
	ctx context.Context,
	query string,
	page int,
	categories, lang, timeRange string,
	safesearch int,
	engines string,
) ([]SearchResult, error) {
	u, err := url.Parse(s.config.SearxngURL + "/search")
	if err != nil {
		return nil, fmt.Errorf("invalid SEARXNG_URL: %w", err)
	}

	q := u.Query()
	q.Set("q", query)
	q.Set("format", "json")
	q.Set("pageno", fmt.Sprintf("%d", page))
	q.Set("safesearch", fmt.Sprintf("%d", safesearch))
	if categories != "" {
		q.Set("categories", categories)
	}
	if lang != "all" && lang != "" {
		q.Set("language", lang)
	}
	if timeRange != "" {
		q.Set("time_range", timeRange)
	}
	if engines != "" {
		q.Set("engines", engines)
	}
	// Private-engine tokens.  SearXNG resolves the full engine reference list
	// first — categories, the `engines` parameter, and `!bang` syntax inside
	// the query alike — and then drops every engine whose `tokens:` list is
	// not satisfied by what the caller presented.  Sending them here is
	// therefore what makes a tokenised engine reachable at all, and omitting
	// them is what makes every *other* tenant's engines unreachable from this
	// relay regardless of what the agent asks for.
	if len(s.config.SearxngTokens) > 0 {
		q.Set("tokens", strings.Join(s.config.SearxngTokens, ","))
	}
	u.RawQuery = q.Encode()

	// Per-user token for SearXNG engines (searxng_user_token.go). A caller
	// without a verified OAuth token searches without one; a failed exchange
	// fails the search rather than quietly dropping the user's identity.
	userToken, err := s.userTokenForSearch(ctx)
	if err != nil && !errors.Is(err, errNoUserToken) {
		return nil, err
	}

	req, err := s.newSearxRequest(http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("failed to build request: %w", err)
	}
	req = req.WithContext(ctx)

	client := s.client
	if userToken != "" {
		req.Header.Set(userTokenHeader, userToken)
		client = s.userTokenClient
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("search request failed: %w", withoutRequestURL(err))
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		callerLogger(ctx).Warn("searxng returned non-200",
			"status", resp.StatusCode,
			"url", redactedUpstreamURL(u),
			"hint", "ensure JSON format is enabled in settings.yml")
		return nil, fmt.Errorf("search backend returned HTTP %d", resp.StatusCode)
	}

	var searxResp searxNGResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 10_000_000)).Decode(&searxResp); err != nil {
		return nil, fmt.Errorf("failed to parse search response: %w", err)
	}

	// A search where some backends failed is not an error — SearXNG returns
	// HTTP 200 with whatever the surviving engines produced — but it is a
	// degraded answer, and until now nothing anywhere said so.  The engines
	// go quiet, results get thinner, the agent's answers get worse, and the
	// first visible symptom is someone concluding the model has regressed.
	// That failure has already cost this project a misdiagnosis: two engines
	// broke on an upstream API change and the relay was suspected first.
	//
	// Warn level, not info: this is the signal an operator needs to see
	// unprompted.  A deployment with many engines configured may see
	// intermittent entries as engines cycle through suspension, which is
	// noisy but correct — the alternative is the silence that caused the
	// misdiagnosis in the first place.
	if failures := parseUnresponsiveEngines(searxResp.UnresponsiveEngines); len(failures) > 0 {
		// Counted as well as logged.  The log line is how an operator
		// diagnoses one incident; the counters are how they find out there
		// is one — and, read against mcp_searches_total, how they learn
		// whether backend flakiness is a background hum or the thing making
		// answers worse.  A log line nobody greps is not monitoring.
		s.metrics.SearchesDegraded.Add(1)
		for _, f := range failures {
			s.metrics.recordEngineFailure(f.Engine)
		}
		callerLogger(ctx).Warn("searxng search was degraded: some engines did not respond",
			"unresponsive_engines", strings.Join(engineNames(failures), ","),
			"unresponsive_count", len(failures),
			"detail", strings.Join(engineFailureDetail(failures), "; "),
			"query", query,
			"results", len(searxResp.Results),
			"hint", "results are incomplete; check the named engines in your SearXNG instance before treating thin results as a relay or model problem")
	}

	return searxResp.Results, nil
}

// withoutRequestURL drops the request URL from a transport error.
//
// http.Client.Do fails with a *url.Error whose text is
// `Get "<the whole URL>": <cause>`, and the SearXNG URL carries SEARXNG_TOKENS
// in its query string. The search error is returned to the caller as the tool
// result and logged, so left as it is a SearXNG outage or timeout hands the
// operator's engine tokens to every caller, the model behind them, and the
// log. The cause alone (connection refused, deadline exceeded, redirect
// refused) is what a caller can act on.
func withoutRequestURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err
	}
	return err
}

// redactedUpstreamURL renders a SearXNG request URL for logging with the
// private-engine tokens stripped.
//
// The `tokens` query parameter carries SEARXNG_TOKENS — operator credentials
// that scope this relay to a subset of a shared instance's engines. Logging the
// raw URL (as the non-200 path once did) writes them into the general log
// stream, which is a broader audience than the credential is scoped for: it is
// the same disclosure /metrics has its own dedicated token to avoid. Only the
// secret is removed; the host, path, and every other parameter — including the
// query, which is already logged by design on the success path and is what an
// operator needs to debug a non-200 — are left intact.
//
// The value is replaced rather than deleted so a reader can tell "tokens were
// sent, redacted here" apart from "no tokens were configured", which is a real
// distinction when diagnosing why a private engine returned nothing.
func redactedUpstreamURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	q := u.Query()
	if q.Get("tokens") == "" {
		return u.String()
	}
	// url.URL.Query() returns a fresh copy, and this shallow struct copy gets
	// its own RawQuery below, so neither the original *url.URL nor the request
	// already sent from it is mutated as a side effect of building a log line.
	redacted := *u
	q.Set("tokens", "[redacted]")
	redacted.RawQuery = q.Encode()
	return redacted.String()
}
