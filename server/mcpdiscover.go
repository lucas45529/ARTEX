package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcphttp"
	"github.com/Autumn-27/norma/mcp"
	actool "github.com/Autumn-27/norma/tool"
)

// mcpClient is the shared surface of a connected MCP server (stdio, Streamable HTTP,
// or legacy SSE),
// so tools/list and cleanup are handled uniformly regardless of transport.
type mcpClient interface {
	Tools(context.Context) ([]actool.CoreTool, error)
	Close() error
}

// connectMCP dials one MCP server per its transport. Callers must Close the client.
func connectMCP(ctx context.Context, m *db.MCPServer, priv ExecPrivilege) (mcpClient, error) {
	switch m.Transport {
	case "stdio":
		if m.Command == "" {
			return nil, fmt.Errorf("stdio transport is missing a command")
		}
		// The stdio command runs as the executor identity, in the scope of the run
		// that connects it (see execpriv.go and mcpStdioLaunch).
		command, args, env, err := mcpStdioLaunch(ctx, priv, m)
		if err != nil {
			return nil, err
		}
		return mcp.NewStdioClient(ctx, m.Name, command, env, args...)
	case "http":
		if m.URL == "" {
			return nil, fmt.Errorf("http transport is missing a URL")
		}
		// env map doubles as HTTP headers (e.g. Authorization).
		return mcphttp.New(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure, m.TimeoutSeconds)
	case "sse":
		if m.URL == "" {
			return nil, fmt.Errorf("sse transport is missing a URL")
		}
		return mcphttp.NewSSE(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure)
	default:
		return nil, fmt.Errorf("unknown transport %q", m.Transport)
	}
}

// mcpStdioLaunch is what starts the stdio MCP server m for the run in ctx: the command
// and arguments (the drop shim around them when agent processes run as the executor)
// and the environment entries the client adds. The server starts in the execution
// scope of the run (execscope.go): the scope's gid, and the scope's home passed on to
// the shim, which rebuilds the rest of the environment from the allowlist and keeps
// the variables the server is configured with. A connection that belongs to no run
// (the settings page tests one) keeps the shared executor identity. It fails when
// the run's scope cannot be determined, and then nothing starts.
func mcpStdioLaunch(ctx context.Context, priv ExecPrivilege, m *db.MCPServer) (command string, args []string, env map[string]string, err error) {
	if isStrictPrivateEgress() && isSharedBrowserMCP(m) {
		rawArgs := jsonStrSlice(m.Args)
		rawEnv := jsonStrMap(m.Env)
		proxy, _ := browserMCPProxy(rawArgs, rawEnv)
		hasCDP := false
		for i := 0; i < len(rawArgs); i++ {
			if rawArgs[i] == "--cdp-endpoint" || strings.HasPrefix(rawArgs[i], "--cdp-endpoint=") {
				hasCDP = true
				break
			}
		}
		if proxy == "" && !hasCDP {
			return "", nil, nil, errors.New("browser MCP requires an egress proxy or shared browser endpoint in private mode")
		}
	}
	priv, err = priv.forRun(agent.RunInfoFrom(ctx))
	if err != nil {
		return "", nil, nil, fmt.Errorf("no execution scope for this run: %w", err)
	}
	command, args, err = execDropCommand(priv, m.Command, jsonStrSlice(m.Args))
	if err != nil {
		return "", nil, nil, err
	}
	mergedEnv := jsonStrMap(m.Env)
	if !isSharedBrowserMCP(m) {
		for _, kv := range strings.Split(os.Getenv("ARTEX_EXEC_SHELL_ENV"), "\n") {
			name, value, ok := strings.Cut(kv, "=")
			if !ok || name == "" {
				continue
			}
			if mergedEnv == nil {
				mergedEnv = map[string]string{}
			}
			if _, exists := mergedEnv[name]; !exists {
				mergedEnv[name] = value
			}
		}
	}
	if isPrivateMode() {
		if mergedEnv == nil {
			mergedEnv = map[string]string{}
		}
		for _, kv := range privateShellHygieneEnvVars {
			name, value, ok := strings.Cut(kv, "=")
			if ok {
				if _, exists := mergedEnv[name]; !exists {
					mergedEnv[name] = value
				}
			}
		}
	}
	// The drop shim rebuilds the environment from the allowlist; the configured
	// variables of the server are named so it keeps them.
	return command, args, withScopeEnv(priv, withExecKeep(priv, mergedEnv)), nil
}

// discoverAndCacheMCP connects to one MCP, lists its tools, and persists the tool
// names to mcp_tools_cache so the UI shows them without a live connection.
func (s *Server) discoverAndCacheMCP(ctx context.Context, m *db.MCPServer) error {
	dataDir := ""
	if s.m != nil {
		dataDir = s.m.dir
	}
	dial, _, revoke, err := browserMCPForRun(ctx, s.browser, m, agent.RunInfo{}, "discover", dataDir)
	if err != nil {
		_ = s.m.pg.UpdateMCPHealth(m.ID, false, err.Error())
		return err
	}
	if revoke != nil {
		defer revoke()
	}
	cl, err := connectMCP(ctx, dial, s.execPriv)
	if err != nil {
		_ = s.m.pg.UpdateMCPHealth(m.ID, false, err.Error())
		return err
	}
	defer cl.Close()
	ts, err := cl.Tools(ctx)
	if err != nil {
		_ = s.m.pg.UpdateMCPHealth(m.ID, false, err.Error())
		return err
	}
	_ = s.m.pg.UpdateMCPHealth(m.ID, true, "")
	tools := make([]db.MCPTool, 0, len(ts))
	for _, t := range ts {
		tools = append(tools, db.MCPTool{Name: t.Name(), Description: t.Description()})
	}
	if err := s.m.pg.SaveMCPTools(m.ID, tools); err != nil {
		return err
	}
	log.Printf("[mcp] %s discovered %d tools and cached them", m.Name, len(tools))
	return nil
}

// discoverEmptyMCPsOnStartup fills the tool cache for any enabled MCP that has none
// yet (notably the seeded browser MCP on first run). Runs sequentially in one
// goroutine so we never spawn many stdio servers at once, and never blocks
// startup. Best-effort: a failure leaves the cache empty to retry next start.
func (s *Server) discoverEmptyMCPsOnStartup() {
	servers, err := s.m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] startup auto-discovery: failed to read the list: %v", err)
		return
	}
	for _, m := range servers {
		if !m.Enabled || len(m.Tools) > 0 {
			continue
		}
		ctx, cancel := context.WithTimeout(s.ctx, 90*time.Second)
		if err := s.discoverAndCacheMCP(ctx, m); err != nil {
			log.Printf("[mcp] startup auto-discovery of %s failed: %v", m.Name, err)
		}
		cancel()
	}
}
