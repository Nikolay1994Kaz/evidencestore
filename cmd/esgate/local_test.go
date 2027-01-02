package main

// Предел и очередь к своей модели в настройках (DECISIONS, п. 171).

import (
	"strings"
	"testing"
	"time"
)

// Чего не сказано, ставит умолчание: минута, и ждут все, кто за неё дождётся (ноль: сколько
// их, считает шлюз). Без предела нет ни очереди, ни срока — назвать их одних значит
// ошибиться, и об этом сказано.
func TestConfigMaxLocalRequests(t *testing.T) {
	const paths = `"listen": "127.0.0.1:8787", "receipts": "r.jsonl", "key": "k"`
	type got struct {
		limit, queue int
		wait         time.Duration
	}
	for body, want := range map[string]got{
		``:                            {},
		`, "max_local_requests": 0`:   {},
		`, "max_local_requests": 1`:   {1, 0, time.Minute},
		`, "max_local_requests": 256`: {256, 0, time.Minute},
		`, "max_local_requests": 2, "max_local_queue": 1, "local_wait_seconds": 3600`:  {2, 1, time.Hour},
		`, "max_local_requests": 2, "max_local_queue": 65536, "local_wait_seconds": 1`: {2, 65536, time.Second},
	} {
		c, err := loadConfig(writeConfig(t, `{`+paths+body+`}`))
		if err != nil {
			t.Errorf("%s: %v", body, err)
			continue
		}
		if g := gateConfig(c, nil, nil, nil); (got{g.MaxLocal, g.LocalQueue, g.LocalWait}) != want {
			t.Errorf("%s: to the gateway %d, %d, %v; want %+v", body, g.MaxLocal, g.LocalQueue, g.LocalWait, want)
		}
	}
	for body, want := range map[string]string{
		`, "max_local_requests": -1`:                            "max_local_requests -1: from 1 to max_requests (256)",
		`, "max_requests": 8, "max_local_requests": 9`:          "max_local_requests 9: from 1 to max_requests (8)",
		`, "max_local_queue": 5`:                                "need max_local_requests",
		`, "local_wait_seconds": 5`:                             "need max_local_requests",
		`, "max_local_requests": 1, "max_local_queue": -1`:      "max_local_queue -1",
		`, "max_local_requests": 1, "max_local_queue": 65537`:   "max_local_queue 65537",
		`, "max_local_requests": 1, "local_wait_seconds": -1`:   "local_wait_seconds -1",
		`, "max_local_requests": 1, "local_wait_seconds": 3601`: "local_wait_seconds 3601",
	} {
		if _, err := loadConfig(writeConfig(t, `{`+paths+body+`}`)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v; want %q", body, err, want)
		}
	}
}

// -check говорит, сколько запросов получит своя модель и кто первый, а предел без своей
// модели — предупреждение.
func TestCheckNamesTheQueueToTheOwnModel(t *testing.T) {
	for name, c := range map[string]struct{ routes, more, want, warns string }{
		"a route for private requests": {`"private": "http://127.0.0.1:4000"`, "", "the office's own model gets 2 requests at once; those who get a turn within 60 seconds wait for it: private ones first, then questions, then the titles and tags of the chat", ""},
		"a local route":                {`"local": true`, "", "the office's own model gets 2 requests at once; those who get a turn", ""},
		"a queue that is named":        {`"local": true`, `"max_local_queue": 5, `, "the office's own model gets 2 requests at once; 5 more wait up to 60 seconds for their turn: private ones first", ""},
		"no own model":                 {`"when_down": ""`, "", "", "max_local_requests is set, but no route leads to a model of the office's own"},
	} {
		_, path := checkBench(t, func(body string) string {
			return strings.Replace(body, `"listen"`, `"max_local_requests": 2, `+c.more+`"routes": [{"path": "/anthropic", "api": "anthropic", "upstream": "https://api.anthropic.com", `+c.routes+`}], "listen"`, 1)
		})
		cfg, err := loadConfig(path)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		warnings, lines, err := check(cfg, path)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if all := strings.Join(lines, "\n"); !strings.Contains(all, c.want) || c.want == "" && strings.Contains(all, "own model gets") {
			t.Errorf("%s: %s", name, all)
		}
		if c.warns != "" && !strings.Contains(warnings, c.warns) || c.warns == "" && strings.Contains(warnings, "max_local_requests") {
			t.Errorf("%s: warnings %s", name, warnings)
		}
	}
}
