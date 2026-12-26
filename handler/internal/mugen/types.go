// Package mugen provides the WebSocket client for the Mugen service.
package mugen

import (
	"sync"

	"github.com/gorilla/websocket"
)

// -------------------------------------------------------------------- //
// Mugen WebSocket protocol constants                                    //
// -------------------------------------------------------------------- //

const (
	// "Head" message types
	HeadRegister      = "Register"
	HeadRegisterAgent = "RegisterAgent"
	HeadAgent         = "Agent"
	HeadListener      = "Listener"

	// "Body" message types
	BodyAgentTask      = "AgentTask"
	BodyAgentRegister  = "AgentRegister"
	BodyAgentResponse  = "AgentResponse"
	BodyAgentOutput    = "AgentOutput"
	BodyAgentBuild     = "AgentBuild"
	BodyListenerExC2   = "ListenerAddExC2"

	// Console message types
	MsgGood  = "Good"
	MsgInfo  = "Info"
	MsgError = "Error"
)

// -------------------------------------------------------------------- //
// Envelope types                                                        //
// -------------------------------------------------------------------- //

// RawMessage is the generic JSON envelope received from the teamserver.
type RawMessage struct {
	Head map[string]any `json:"Head"`
	Body map[string]any `json:"Body"`
}

// AgentMeta holds the agent metadata returned by Mugen.
type AgentMeta map[string]any

// -------------------------------------------------------------------- //
// Agent definition                                                      //
// -------------------------------------------------------------------- //

// AgentFormat describes a payload format offered to the operator.
type AgentFormat struct {
	Name      string
	Extension string
}

// AgentCommandParam describes a command parameter.
type AgentCommandParam struct {
	Name       string
	IsFilePath bool
	IsOptional bool
}

// AgentCommand describes a command offered by the agent.
type AgentCommand struct {
	CommandId   int
	Name        string
	Description string
	Help        string
	NeedAdmin   bool
	Mitre       []string
	Params      []AgentCommandParam
	Anonymous   bool

	// JobGenerate generates the binary task bytes from the provided arguments.
	// args["DemonID"] holds the agent session identifier.
	JobGenerate func(agent *AgentDef, args map[string]any) ([]byte, error)
}

// AgentDef holds the complete definition of the Xayah agent.
type AgentDef struct {
	Name           string
	Description    string
	Version        string
	Author         string
	MagicValue     string // e.g. "0x58415941"
	Arch           []string
	Formats        []AgentFormat
	BuildingConfig map[string]any
	Commands       []AgentCommand

	// Response is called for each HTTP packet received from the agent.
	// Returns the HTTP response bytes to send back to the agent.
	Response func(svc *Client, body map[string]any) []byte

	// Generate is called when an operator requests a payload.
	Generate func(svc *Client, body map[string]any)
}

// ToMap serialises the definition for sending to Mugen (HeadRegisterAgent).
func (a *AgentDef) ToMap() map[string]any {
	cmds := make([]map[string]any, 0, len(a.Commands))
	for _, c := range a.Commands {
		params := make([]map[string]any, 0, len(c.Params))
		for _, p := range c.Params {
			params = append(params, map[string]any{
				"Name":       p.Name,
				"IsOptional": p.IsOptional,
				"IsFilePath": p.IsFilePath,
			})
		}
		cmds = append(cmds, map[string]any{
			"Name":        c.Name,
			"Description": c.Description,
			"Help":        c.Help,
			"NeedAdmin":   c.NeedAdmin,
			"Mitre":       c.Mitre,
			"Params":      params,
			"Anonymous":   c.Anonymous,
		})
	}

	fmts := make([]map[string]any, 0, len(a.Formats))
	for _, f := range a.Formats {
		fmts = append(fmts, map[string]any{
			"Name":      f.Name,
			"Extension": f.Extension,
		})
	}

	return map[string]any{
		"Name":        a.Name,
		"Description": a.Description,
		"Version":     a.Version,
		"Author":      a.Author,
		"MagicValue":  a.MagicValue,
		"Arch":        a.Arch,
		"Formats":     fmts,
		"BuildConfig": a.BuildingConfig,
		"Commands":    cmds,
	}
}

// FindCommand returns the command matching the given name, or nil.
func (a *AgentDef) FindCommand(name string) *AgentCommand {
	for i := range a.Commands {
		if a.Commands[i].Name == name {
			return &a.Commands[i]
		}
	}
	return nil
}

// -------------------------------------------------------------------- //
// Client                                                                //
// -------------------------------------------------------------------- //

// Client is the Mugen service WebSocket client.
type Client struct {
	Host     string
	Path     string
	Password string

	conn          *websocket.Conn
	mu            sync.Mutex
	authenticated bool

	// Registered agent definition
	agentDef *AgentDef

	// Channels for BodyAgentTask "Get" responses.
	pendingTasks   map[string]chan []byte
	pendingTasksMu sync.RWMutex
}

// NewClient creates a Mugen client.
func NewClient(host, path, password string) *Client {
	return &Client{
		Host:     host,
		Path:     path,
		Password: password,
	}
}

// AgentInfoToMeta converts an agent map to AgentMeta.
func AgentInfoToMeta(agentInfo any) AgentMeta {
	if agentInfo == nil {
		return nil
	}
	m, ok := agentInfo.(map[string]any)
	if !ok {
		return nil
	}
	return AgentMeta(m)
}
