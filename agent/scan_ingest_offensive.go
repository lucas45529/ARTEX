package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

func offensiveUnverifiedFact(s *scanIngest, summary string, detail any) {
	b, _ := json.Marshal(detail)
	s.Facts = append(s.Facts, factItem{
		Summary: summary, Detail: strconv.Quote(string(b)), Evidence: summary,
		Confidence: "inferred", Source: "inference",
	})
}

// Additional machine-readable offensive outputs share the existing confinement,
// deduplication and provenance path. Endpoint observations stay observed;
// source-derived candidates, SAST alerts and ranked leads stay inferred.

type katanaResult struct {
	Request struct {
		Method   string `json:"method"`
		Endpoint string `json:"endpoint"`
	} `json:"request"`
	Endpoint string `json:"endpoint"`
	Response struct {
		StatusCode int `json:"status_code"`
	} `json:"response"`
}

type feroxbusterResult struct {
	Type          string `json:"type"`
	URL           string `json:"url"`
	Status        int    `json:"status"`
	ContentLength int64  `json:"content_length"`
	Words         int    `json:"words"`
	Lines         int    `json:"lines"`
}

type jsluiceResult struct {
	URL         string   `json:"url"`
	Method      string   `json:"method"`
	QueryParams []string `json:"queryParams"`
}

// addOffensiveURL records a live URL observation and groups high-volume output
// just like the original httpx/ffuf readers.
func (s *scanIngest) addOffensiveURL(source, raw string, status int, length int64, detail map[string]any) {
	if s.full() {
		return
	}
	u, host := scanURL(raw)
	if u == "" {
		s.Skipped++
		return
	}
	s.Events++
	s.hosts[host] = true
	s.urls[u] = true
	item := assetInputItem{Type: "service", URL: u}
	if status > 0 {
		item.StatusCode = &status
	}
	if length > 0 {
		item.ContentLength = &length
	}
	s.Assets = append(s.Assets, item)
	s.note("urls", fmt.Sprintf("%s %d", u, status))
	detail["url"] = u
	s.queueGroupedFact(scanGroupKey{kind: source, host: host, bucket: fmt.Sprintf("%d", status)}, scanGroupEntry{
		summary: fmt.Sprintf("%s: %s returned status %d", source, u, status),
		detail:  detail,
		sample:  u,
	}, "")
}

func readKatanaJSONL(r io.Reader, s *scanIngest) (err error) {
	s.Oversized, err = readJSONLines(r, func(line []byte) {
		var v katanaResult
		if json.Unmarshal(line, &v) != nil {
			s.Skipped++
			return
		}
		raw := v.Endpoint
		if raw == "" {
			raw = v.Request.Endpoint
		}
		s.addOffensiveURL("katana", raw, v.Response.StatusCode, 0, map[string]any{"method": v.Request.Method})
	})
	s.finalize()
	return err
}

func readFeroxbusterJSONL(r io.Reader, s *scanIngest) (err error) {
	s.Oversized, err = readJSONLines(r, func(line []byte) {
		var v feroxbusterResult
		if json.Unmarshal(line, &v) != nil || (v.Type != "" && v.Type != "response") {
			s.Skipped++
			return
		}
		s.addOffensiveURL("feroxbuster", v.URL, v.Status, v.ContentLength, map[string]any{"words": v.Words, "lines": v.Lines})
	})
	s.finalize()
	return err
}

func readJsluiceJSONL(r io.Reader, s *scanIngest) (err error) {
	s.Oversized, err = readJSONLines(r, func(line []byte) {
		var v jsluiceResult
		if s.full() {
			return
		}
		if json.Unmarshal(line, &v) != nil {
			s.Skipped++
			return
		}
		u, host := scanURL(v.URL)
		if u == "" {
			s.Skipped++
			return
		}
		s.Events++
		s.hosts[host] = true
		s.urls[u] = true
		s.Assets = append(s.Assets, assetInputItem{Type: "service", URL: u})
		s.note("urls", u)
		offensiveUnverifiedFact(s, fmt.Sprintf("jsluice: script references %s", u), map[string]any{
			"url": u, "method": v.Method, "query_params": v.QueryParams,
		})
	})
	return err
}

func readArjunJSON(r io.Reader, s *scanIngest) error {
	var doc map[string]struct {
		Method string   `json:"method"`
		Params []string `json:"params"`
	}
	dec := json.NewDecoder(r)
	if err := dec.Decode(&doc); err != nil {
		return err
	}
	if err := requireJSONEOF(dec); err != nil {
		return err
	}
	urls := make([]string, 0, len(doc))
	for raw := range doc {
		urls = append(urls, raw)
	}
	sort.Strings(urls)
	for _, raw := range urls {
		v := doc[raw]
		if s.full() {
			break
		}
		u, host := scanURL(raw)
		if u == "" {
			s.Skipped++
			continue
		}
		params := make([]string, 0, len(v.Params))
		for _, p := range v.Params {
			if token := bbotToken(p); token != "" {
				params = append(params, token)
			}
		}
		if len(params) == 0 {
			s.Skipped++
			continue
		}
		sort.Strings(params)
		s.Events++
		s.hosts[host] = true
		s.urls[u] = true
		s.Assets = append(s.Assets, assetInputItem{Type: "service", URL: u})
		s.note("parameters", u+" "+strings.Join(params, ","))
		offensiveUnverifiedFact(s, fmt.Sprintf("arjun: %s has %d discovered query parameters", u, len(params)), map[string]any{
			"url": u, "method": v.Method, "params": params,
		})
	}
	return nil
}

func readLeadsTSV(r io.Reader, s *scanIngest) (err error) {
	s.Oversized, err = readJSONLines(r, func(line []byte) {
		fields := strings.Split(string(line), "\t")
		if len(fields) == 6 && fields[0] == "source" && fields[1] == "class" {
			return
		}
		if len(fields) != 6 {
			s.Skipped++
			return
		}
		source, class := bbotToken(fields[0]), bbotToken(fields[1])
		if source == "" || class == "" {
			s.Skipped++
			return
		}
		if s.full() {
			return
		}
		u, host := scanURL(fields[2])
		if u == "" {
			s.Skipped++
			return
		}
		s.Events++
		s.hosts[host] = true
		s.urls[u] = true
		s.Assets = append(s.Assets, assetInputItem{Type: "service", URL: u})
		s.note("leads", source+" "+class+" "+u)
		offensiveUnverifiedFact(s, fmt.Sprintf("lead %s/%s on %s (%s); independent reproduction required", source, class, u, fields[4]), map[string]any{
			"source": source, "class": class, "url": u, "detail": fields[3], "rank": fields[4], "also_seen_by": fields[5],
		})
	})
	return err
}

// SARIF 2.1.0 is the common denominator of semgrep, CodeQL, Trivy, gitleaks,
// Slither and other analyzers. Results are leads, never auto-verified findings.
type sarifDocument struct {
	Version string `json:"version"`
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name string `json:"name"`
			} `json:"driver"`
		} `json:"tool"`
		Results []struct {
			RuleID  string `json:"ruleId"`
			Level   string `json:"level"`
			Message struct {
				Text string `json:"text"`
			} `json:"message"`
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI string `json:"uri"`
					} `json:"artifactLocation"`
					Region struct {
						StartLine int `json:"startLine"`
					} `json:"region"`
				} `json:"physicalLocation"`
			} `json:"locations"`
		} `json:"results"`
	} `json:"runs"`
}

func requireJSONEOF(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); errors.Is(err, io.EOF) {
		return nil
	} else if err != nil {
		return err
	}
	return errors.New("multiple JSON documents")
}

func readSARIF(r io.Reader, s *scanIngest) error {
	var doc sarifDocument
	dec := json.NewDecoder(r)
	if err := dec.Decode(&doc); err != nil {
		return err
	}
	if err := requireJSONEOF(dec); err != nil {
		return err
	}
	if doc.Version != "2.1.0" {
		return errors.New("not SARIF 2.1.0")
	}
	for _, run := range doc.Runs {
		tool := bbotToken(run.Tool.Driver.Name)
		if tool == "" {
			tool = "unknown"
		}
		for _, result := range run.Results {
			if s.full() {
				continue
			}
			rule := bbotToken(result.RuleID)
			if rule == "" || len(result.Locations) == 0 {
				s.Skipped++
				continue
			}
			loc := result.Locations[0].PhysicalLocation
			uri := loc.ArtifactLocation.URI
			level := bbotToken(result.Level)
			if level == "" {
				level = "warning"
			}
			detail := map[string]any{
				"tool": tool, "rule_id": rule, "level": level, "message": result.Message.Text,
				"location": uri, "start_line": loc.Region.StartLine,
			}
			if u, host := scanURL(uri); u != "" {
				s.Events++
				s.hosts[host] = true
				s.urls[u] = true
				s.Assets = append(s.Assets, assetInputItem{Type: "service", URL: u})
				detail["location"] = u
				s.note("sarif", tool+" "+rule+" "+host)
				offensiveUnverifiedFact(s, fmt.Sprintf("sarif: %s rule %s (%s) reported on %s; verification required", tool, rule, level, host), detail)
				continue
			}
			if strings.TrimSpace(uri) == "" {
				s.Skipped++
				continue
			}
			s.Events++
			s.note("sarif", tool+" "+rule)
			offensiveUnverifiedFact(s, fmt.Sprintf("sarif: %s rule %s (%s) reported a source location; verification required", tool, rule, level), detail)
		}
	}
	return nil
}
