package agent

import (
	"testing"
)

func TestPollLoopDetector(t *testing.T) {
	type step struct {
		id      string
		tool    string
		input   string
		output  string
		isError bool
		want    bool
	}
	cases := []struct {
		name  string
		steps []step
	}{
		{
			name: "three_identical_webfetch_polls_interleaved_with_sleep_triggers",
			steps: []step{
				{id: "1", tool: "WebFetch", input: `{"url":"https://a.ctf/api/v1/estate"}`, output: `{"records":173}`},
				{id: "s1", tool: "Sleep", input: `{"seconds":60}`, output: "slept"},
				{id: "2", tool: "WebFetch", input: `{"url":"https://a.ctf/api/v1/estate"}`, output: `{"records":173}`},
				{id: "s2", tool: "Sleep", input: `{"seconds":60}`, output: "slept"},
				{id: "3", tool: "WebFetch", input: `{"url":"https://a.ctf/api/v1/estate"}`, output: `{"records":173}`, want: true},
			},
		},
		{
			name: "bash_curl_get_and_bash_sleep_triggers_on_third_repeat",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"curl -s https://a.ctf/status"}`, output: "churned"},
				{id: "s1", tool: "Bash", input: `{"command":"sleep 30"}`, output: ""},
				{id: "2", tool: "Bash", input: `{"command":"curl -s https://a.ctf/status"}`, output: "churned"},
				{id: "s2", tool: "Bash", input: `{"command":"sleep 30"}`, output: ""},
				{id: "3", tool: "Bash", input: `{"command":"curl -s https://a.ctf/status"}`, output: "churned", want: true},
			},
		},
		{
			name: "changing_response_body_resets_streak",
			steps: []step{
				{id: "1", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "v1"},
				{id: "s1", tool: "Sleep", input: `{"seconds":10}`, output: "ok"},
				{id: "2", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "v2"},
				{id: "s2", tool: "Sleep", input: `{"seconds":10}`, output: "ok"},
				{id: "3", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "v2", want: false},
			},
		},
		{
			name: "bash_python_time_sleep_triggers_on_third_repeat",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"curl -s https://a.ctf/status"}`, output: "pending"},
				{id: "s1", tool: "Bash", input: `{"command":"python3 -c 'import time; time.sleep(30)'"}`, output: ""},
				{id: "2", tool: "Bash", input: `{"command":"curl -s https://a.ctf/status"}`, output: "pending"},
				{id: "s2", tool: "Bash", input: `{"command":"python3 -c 'import time; time.sleep(30)'"}`, output: ""},
				{id: "3", tool: "Bash", input: `{"command":"curl -s https://a.ctf/status"}`, output: "pending", want: true},
			},
		},
		{
			name: "bash_python_asyncio_sleep_triggers_on_third_repeat",
			steps: []step{
				{id: "1", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "pending"},
				{id: "s1", tool: "Bash", input: `{"command":"python3 -c \"import asyncio; asyncio.run(asyncio.sleep(15))\""}`, output: ""},
				{id: "2", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "pending"},
				{id: "s2", tool: "Bash", input: `{"command":"python3 -c \"import asyncio; asyncio.run(asyncio.sleep(15))\""}`, output: ""},
				{id: "3", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "pending", want: true},
			},
		},
		{
			name: "bash_node_settimeout_triggers_on_third_repeat",
			steps: []step{
				{id: "1", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "pending"},
				{id: "s1", tool: "Bash", input: `{"command":"node -e \"setTimeout(() => {}, 5000)\""}`, output: ""},
				{id: "2", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "pending"},
				{id: "s2", tool: "Bash", input: `{"command":"node -e \"await new Promise(r => setTimeout(r, 5000))\""}`, output: ""},
				{id: "3", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "pending", want: true},
			},
		},
		{
			name: "bash_thread_sleep_triggers_on_third_repeat",
			steps: []step{
				{id: "1", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "pending"},
				{id: "s1", tool: "Bash", input: `{"command":"groovy -e \"Thread.sleep(5000)\""}`, output: ""},
				{id: "2", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "pending"},
				{id: "s2", tool: "Bash", input: `{"command":"groovy -e \"Thread.sleep(5000)\""}`, output: ""},
				{id: "3", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "pending", want: true},
			},
		},
		{
			name: "bash_chained_sleep_and_poll_still_tracked_and_triggers",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"python3 -c 'import time; time.sleep(5)' && curl -s https://a.ctf/status"}`, output: "pending"},
				{id: "2", tool: "Bash", input: `{"command":"python3 -c 'import time; time.sleep(5)' && curl -s https://a.ctf/status"}`, output: "pending"},
				{id: "3", tool: "Bash", input: `{"command":"python3 -c 'import time; time.sleep(5)' && curl -s https://a.ctf/status"}`, output: "pending", want: true},
			},
		},
		{
			name: "bash_inline_python_sleep_and_requests_poll_triggers",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"python3 -c \"import time, requests; time.sleep(5); print(requests.get('https://a.ctf/status').text)\""}`, output: "pending"},
				{id: "2", tool: "Bash", input: `{"command":"python3 -c \"import time, requests; time.sleep(5); print(requests.get('https://a.ctf/status').text)\""}`, output: "pending"},
				{id: "3", tool: "Bash", input: `{"command":"python3 -c \"import time, requests; time.sleep(5); print(requests.get('https://a.ctf/status').text)\""}`, output: "pending", want: true},
			},
		},
		{
			name: "repeated_identical_error_polls_trigger_on_third_repeat",
			steps: []step{
				{id: "1", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "dial tcp: connection refused", isError: true},
				{id: "s1", tool: "Sleep", input: `{"seconds":15}`, output: "slept"},
				{id: "2", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "dial tcp: connection refused", isError: true},
				{id: "s2", tool: "Sleep", input: `{"seconds":15}`, output: "slept"},
				{id: "3", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "dial tcp: connection refused", isError: true, want: true},
			},
		},
		{
			name: "error_to_non_error_transition_or_different_error_resets_streak",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"curl -s https://a.ctf/status"}`, output: "timeout", isError: true},
				{id: "s1", tool: "Sleep", input: `{"seconds":10}`, output: "ok"},
				{id: "2", tool: "Bash", input: `{"command":"curl -s https://a.ctf/status"}`, output: "timeout", isError: false},
				{id: "s2", tool: "Sleep", input: `{"seconds":10}`, output: "ok"},
				{id: "3", tool: "Bash", input: `{"command":"curl -s https://a.ctf/status"}`, output: "timeout", isError: true, want: false},
				{id: "s3", tool: "Sleep", input: `{"seconds":10}`, output: "ok"},
				{id: "4", tool: "Bash", input: `{"command":"curl -s https://a.ctf/status"}`, output: "502 bad gateway", isError: true, want: false},
			},
		},
		{
			name: "interleaved_metadata_tools_preserve_poll_streak",
			steps: []step{
				{id: "1", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "pending"},
				{id: "m1", tool: "lease_status", input: `{}`, output: "ok"},
				{id: "s1", tool: "Sleep", input: `{"seconds":10}`, output: "slept"},
				{id: "m2", tool: "task_brief", input: `{}`, output: "brief"},
				{id: "m3", tool: "list_findings", input: `{}`, output: "[]"},
				{id: "2", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "pending"},
				{id: "m4", tool: "list_facts", input: `{}`, output: "[]"},
				{id: "s2", tool: "Sleep", input: `{"seconds":10}`, output: "slept"},
				{id: "m5", tool: "list_goals", input: `{}`, output: "[]"},
				{id: "3", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "pending", want: true},
			},
		},
		{
			name: "non_metadata_other_tool_resets_poll_streak",
			steps: []step{
				{id: "1", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "pending"},
				{id: "s1", tool: "Sleep", input: `{"seconds":10}`, output: "slept"},
				{id: "2", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "pending"},
				{id: "o1", tool: "record_fact", input: `{"summary":"x"}`, output: "recorded"},
				{id: "s2", tool: "Sleep", input: `{"seconds":10}`, output: "slept"},
				{id: "3", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "pending", want: false},
			},
		},
		{
			name: "lowercase_sleep_via_execute_extra_tool_triggers_on_third_repeat",
			steps: []step{
				{id: "1", tool: "ExecuteExtraTool", input: `{"tool_name":"WebFetch","params":{"url":"https://a.ctf/status"}}`, output: "pending"},
				{id: "m1", tool: "ExecuteExtraTool", input: `{"tool_name":"lease_status"}`, output: "ok"},
				{id: "s1", tool: "ExecuteExtraTool", input: `{"tool_name":"sleep","params":{"seconds":30}}`, output: "slept"},
				{id: "2", tool: "ExecuteExtraTool", input: `{"tool_name":"WebFetch","params":{"url":"https://a.ctf/status"}}`, output: "pending"},
				{id: "s2", tool: "sleep", input: `{"seconds":30}`, output: "slept"},
				{id: "3", tool: "ExecuteExtraTool", input: `{"tool_name":"WebFetch","params":{"url":"https://a.ctf/status"}}`, output: "pending", want: true},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := newPollLoopDetector()
			for _, st := range tc.steps {
				d.onToolUse(st.id, st.tool, st.input)
				got := d.onToolResult(st.id, st.output, st.isError)
				if got != st.want {
					t.Fatalf("step %s (%s): got triggered=%v, want %v", st.id, st.tool, got, st.want)
				}
			}
		})
	}
}
