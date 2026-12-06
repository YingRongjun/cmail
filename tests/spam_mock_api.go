// spam_mock_api.go - mock decision-model API for testing the cmaild spam
// filter hook (step-3 of the Laya integration plan).
//
// Usage: go run spam_mock_api.go -addr 127.0.0.1:18081 -mode <mode>
//   modes:
//     spam   → decision "spam",  score 0.97 (delivery → Junk mailbox)
//     junk   → decision "junk",  score 0.70
//     clean  → decision "clean", score 0.05
//     delay  → sleep 6s, then spam  (tests the API timeout → fail open)
//     garbage→ content is not JSON  (tests parse tolerance → fail open)
//     error  → HTTP 500 with an error body
//     chunk  → spam decision answered with Transfer-Encoding: chunked and
//              forced flushes, like real cloud APIs (DeepSeek) even under
//              Connection: close  (tests the de-chunk path)
// Responds to every POST with an OpenAI-style body whose content is the
// flat decision contract {"decision": ..., "score": ...}.
package main

import (
	"flag"
	"fmt"
	"net/http"
	"time"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:18081", "listen address")
	mode := flag.String("mode", "spam", "spam|junk|clean|delay|garbage|error|chunk")
	flag.Parse()

	decision, score := "clean", 0.05
	switch *mode {
	case "spam", "delay", "chunk":
		decision, score = "spam", 0.97
	case "junk":
		decision, score = "junk", 0.70
	}
	content := fmt.Sprintf(`{"decision": %q, "score": %.2f}`, decision, score)
	if *mode == "garbage" {
		content = "not json at all — 你好世界"
	}

	handler := func(w http.ResponseWriter, r *http.Request) {
		fmt.Printf("%s %s %s\n", time.Now().Format("15:04:05"), r.Method, r.URL.Path)
		if *mode == "error" {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintln(w, `{"error": {"message": "mock internal error"}}`)
			return
		}
		if *mode == "delay" {
			time.Sleep(6 * time.Second)
		}
		w.Header().Set("Content-Type", "application/json")
		if *mode == "chunk" {
			// hide Content-Length (forces Go into chunked encoding) and
			// flush in pieces so several real chunks go out
			w.Header().Del("Content-Length")
			body := fmt.Sprintf(`{"choices": [{"message": {"role": "assistant", `+
				`"content": %q}}]}`, content)
			fl, _ := w.(http.Flusher)
			for _, part := range []string{body[:20], body[20:60], body[60:]} {
				fmt.Fprint(w, part)
				if fl != nil {
					fl.Flush()
				}
			}
			return
		}
		fmt.Fprintf(w, `{"choices": [{"message": {"role": "assistant", `+
			`"content": %q}}]}`, content)
	}
	fmt.Printf("mock API (%s) listening on http://%s\n", *mode, *addr)
	http.ListenAndServe(*addr, http.HandlerFunc(handler))
}
