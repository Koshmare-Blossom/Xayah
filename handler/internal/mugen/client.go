package mugen

import (
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"math/rand"
	"net/url"

	"xayah-handler/internal/logger"

	"github.com/gorilla/websocket"
)

// -------------------------------------------------------------------- //
// Connection and authentication                                         //
// -------------------------------------------------------------------- //

// Connect establishes the WebSocket connection and authenticates.
func (c *Client) Connect() error {
	if c.Host == "" || c.Path == "" {
		return errors.New("mugen.Connect: Host and Path are required")
	}

	u := url.URL{Scheme: "wss", Host: c.Host, Path: "/" + c.Path}
	dialer := *websocket.DefaultDialer
	dialer.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec

	conn, _, err := dialer.Dial(u.String(), nil)
	if err != nil {
		return fmt.Errorf("mugen.Connect: dial %s: %w", u.String(), err)
	}
	c.conn = conn
	c.pendingTasks = make(map[string]chan []byte)

	logger.Info("Connected to Mugen teamserver: %s", u.String())

	if err := c.authenticate(); err != nil {
		_ = c.conn.Close()
		c.conn = nil
		return fmt.Errorf("mugen.Connect: authentication: %w", err)
	}

	logger.Info("Authentication successful")
	return nil
}

func (c *Client) authenticate() error {
	// Mugen hashes the password (SHA3-256) server-side.
	// We send the plaintext password.
	authReq := map[string]map[string]any{
		"Head": {"Type": HeadRegister},
		"Body": {"Password": c.Password},
	}
	if err := c.writeJSON(authReq); err != nil {
		return fmt.Errorf("send: %w", err)
	}

	var authResp map[string]map[string]any
	if err := c.conn.ReadJSON(&authResp); err != nil {
		return fmt.Errorf("read response: %w", err)
	}

	body, ok := authResp["Body"]
	if !ok {
		return errors.New("missing Body in response")
	}
	success, ok := body["Success"].(bool)
	if !ok || !success {
		return errors.New("authentication rejected by teamserver")
	}

	c.authenticated = true
	return nil
}

// -------------------------------------------------------------------- //
// Agent definition registration                                         //
// -------------------------------------------------------------------- //

// RegisterAgentDef registers the Xayah agent definition with Mugen.
func (c *Client) RegisterAgentDef(def *AgentDef) error {
	if !c.authenticated {
		return errors.New("mugen.RegisterAgentDef: not authenticated")
	}
	c.agentDef = def

	req := map[string]map[string]any{
		"Head": {"Type": HeadRegisterAgent},
		"Body": {"Agent": def.ToMap()},
	}
	if err := c.writeJSON(req); err != nil {
		return fmt.Errorf("mugen.RegisterAgentDef: %w", err)
	}
	logger.Info("Agent %s registered with Mugen", def.Name)
	return nil
}

// -------------------------------------------------------------------- //
// Agent session registration                                            //
// -------------------------------------------------------------------- //

// RegisterAgent notifies Mugen of a new agent check-in.
func (c *Client) RegisterAgent(agentHeader any, registerInfo map[string]any) error {
	if !c.authenticated {
		return errors.New("mugen.RegisterAgent: not authenticated")
	}
	req := map[string]map[string]any{
		"Head": {"Type": HeadAgent},
		"Body": {
			"Type":         BodyAgentRegister,
			"AgentHeader":  agentHeader,
			"RegisterInfo": registerInfo,
		},
	}
	return c.writeJSON(req)
}

// -------------------------------------------------------------------- //
// Console output                                                        //
// -------------------------------------------------------------------- //

// ConsoleWrite sends text output to the operator console.
func (c *Client) ConsoleWrite(agentID, msgType, message, output string) error {
	if !c.authenticated {
		return errors.New("mugen.ConsoleWrite: not authenticated")
	}
	switch msgType {
	case MsgGood, MsgInfo, MsgError:
	default:
		return fmt.Errorf("mugen.ConsoleWrite: invalid msgType %q", msgType)
	}
	req := map[string]map[string]any{
		"Head": {"Type": HeadAgent},
		"Body": {
			"Type":    BodyAgentOutput,
			"AgentID": agentID,
			"Callback": map[string]any{
				"Type":    msgType,
				"Message": message,
				"Output":  output,
			},
		},
	}
	return c.writeJSON(req)
}

// -------------------------------------------------------------------- //
// Task queue                                                            //
// -------------------------------------------------------------------- //

// GetTaskQueue requests and returns the agent's task queue from Mugen.
func (c *Client) GetTaskQueue(agentInfo any) ([]byte, error) {
	if !c.authenticated {
		return nil, errors.New("mugen.GetTaskQueue: not authenticated")
	}

	randID := generateRandID()

	ch := make(chan []byte, 1)
	c.pendingTasksMu.Lock()
	c.pendingTasks[randID] = ch
	c.pendingTasksMu.Unlock()

	defer func() {
		c.pendingTasksMu.Lock()
		delete(c.pendingTasks, randID)
		c.pendingTasksMu.Unlock()
	}()

	req := map[string]map[string]any{
		"Head": {"Type": HeadAgent},
		"Body": {
			"Type":   BodyAgentTask,
			"Agent":  agentInfo,
			"Task":   "Get",
			"RandID": randID,
		},
	}
	if err := c.writeJSON(req); err != nil {
		return nil, fmt.Errorf("mugen.GetTaskQueue: send: %w", err)
	}

	tasks := <-ch
	return tasks, nil
}

// -------------------------------------------------------------------- //
// Builder (payload delivery to operator)                                //
// -------------------------------------------------------------------- //

// BuilderLog sends a text message to the builder console.
func (c *Client) BuilderLog(clientID, msgType, message string) error {
	if !c.authenticated {
		return errors.New("mugen.BuilderLog: not authenticated")
	}
	req := map[string]map[string]any{
		"Head": {"Type": HeadAgent},
		"Body": {
			"Type":     BodyAgentBuild,
			"ClientID": clientID,
			"Message": map[string]string{
				"Type":    msgType,
				"Message": message,
			},
		},
	}
	return c.writeJSON(req)
}

// BuilderPayload sends the compiled payload (shellcode) to the operator.
func (c *Client) BuilderPayload(clientID, fileName string, payload []byte) error {
	if !c.authenticated {
		return errors.New("mugen.BuilderPayload: not authenticated")
	}
	req := map[string]map[string]any{
		"Head": {"Type": HeadAgent},
		"Body": {
			"Type":     BodyAgentBuild,
			"ClientID": clientID,
			"Message": map[string]string{
				"FileName": fileName,
				"Payload":  base64.StdEncoding.EncodeToString(payload),
			},
		},
	}
	return c.writeJSON(req)
}

// -------------------------------------------------------------------- //
// Main loop                                                             //
// -------------------------------------------------------------------- //

// Run starts the WebSocket read loop (blocking).
func (c *Client) Run() error {
	if c.conn == nil {
		return errors.New("mugen.Run: connection not established")
	}
	for {
		var raw RawMessage
		if err := c.conn.ReadJSON(&raw); err != nil {
			return fmt.Errorf("mugen.Run: read: %w", err)
		}
		go c.dispatch(raw)
	}
}

// Close closes the WebSocket connection.
func (c *Client) Close() {
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
}

// -------------------------------------------------------------------- //
// Internal dispatch                                                     //
// -------------------------------------------------------------------- //

func (c *Client) dispatch(msg RawMessage) {
	headType, _ := msg.Head["Type"].(string)
	bodyType, _ := msg.Body["Type"].(string)

	switch headType {
	case HeadAgent:
		c.dispatchAgent(msg, bodyType)
	default:
		logger.Debug("mugen.dispatch: ignoring message type %q", headType)
	}
}

func (c *Client) dispatchAgent(msg RawMessage, bodyType string) {
	switch bodyType {

	// ---- HTTP packet received from the agent ----
	case BodyAgentResponse:
		if c.agentDef == nil || c.agentDef.Response == nil {
			logger.Warn("mugen.dispatch: BodyAgentResponse without Response handler")
			return
		}
		respBytes := c.agentDef.Response(c, msg.Body)

		// Forward the response to Mugen
		respBody := make(map[string]any, len(msg.Body))
		for k, v := range msg.Body {
			respBody[k] = v
		}
		respBody["Response"] = base64.StdEncoding.EncodeToString(respBytes)

		reply := map[string]any{
			"Head": msg.Head,
			"Body": respBody,
		}
		if err := c.writeJSON(reply); err != nil {
			logger.Error("mugen.dispatch: forward response: %v", err)
		}

	// ---- Operator sends a task ----
	case BodyAgentTask:
		task, _ := msg.Body["Task"].(string)
		switch task {
		case "Add":
			c.handleTaskAdd(msg)
		case "Get":
			c.handleTaskGetResponse(msg)
		default:
			logger.Warn("mugen.dispatch: unknown BodyAgentTask Task=%q", task)
		}

	// ---- Payload build request ----
	case BodyAgentBuild:
		if c.agentDef == nil || c.agentDef.Generate == nil {
			logger.Warn("mugen.dispatch: BodyAgentBuild without Generate handler")
			return
		}
		c.agentDef.Generate(c, msg.Body)

	default:
		logger.Debug("mugen.dispatch: BodyType=%q ignored", bodyType)
	}
}

// handleTaskAdd: the operator sends a command -> generate the task bytes.
func (c *Client) handleTaskAdd(msg RawMessage) {
	if c.agentDef == nil {
		logger.Warn("mugen.handleTaskAdd: agentDef not set")
		return
	}

	cmdBody, ok := msg.Body["Command"].(map[string]any)
	if !ok {
		logger.Error("mugen.handleTaskAdd: missing or invalid Command field")
		return
	}

	cmdName, _ := cmdBody["Command"].(string)
	if cmdName == "" {
		logger.Error("mugen.handleTaskAdd: empty command name")
		return
	}

	cmd := c.agentDef.FindCommand(cmdName)
	if cmd == nil {
		logger.Error("mugen.handleTaskAdd: unknown command %q", cmdName)
		return
	}

	taskBytes, err := cmd.JobGenerate(c.agentDef, cmdBody)
	if err != nil {
		logger.Error("mugen.handleTaskAdd: %s: %v", cmdName, err)
		return
	}

	// Update the Command field with base64-encoded task bytes
	respBody := make(map[string]any, len(msg.Body))
	for k, v := range msg.Body {
		respBody[k] = v
	}
	respBody["Command"] = base64.StdEncoding.EncodeToString(taskBytes)

	reply := map[string]any{
		"Head": msg.Head,
		"Body": respBody,
	}
	if err := c.writeJSON(reply); err != nil {
		logger.Error("mugen.handleTaskAdd: forward: %v", err)
	}
}

// handleTaskGetResponse: Mugen responds to our "Get" request with the task queue.
func (c *Client) handleTaskGetResponse(msg RawMessage) {
	randID, _ := msg.Body["RandID"].(string)
	if randID == "" {
		logger.Warn("mugen.handleTaskGetResponse: missing RandID")
		return
	}

	var tasks []byte
	if tasksB64, ok := msg.Body["TasksQueue"].(string); ok && tasksB64 != "" {
		var err error
		if tasks, err = base64.StdEncoding.DecodeString(tasksB64); err != nil {
			logger.Error("mugen.handleTaskGetResponse: base64 decode: %v", err)
		}
	}

	c.pendingTasksMu.RLock()
	ch, ok := c.pendingTasks[randID]
	c.pendingTasksMu.RUnlock()

	if ok {
		ch <- tasks
	} else {
		logger.Debug("mugen.handleTaskGetResponse: no channel found for RandID=%q", randID)
	}
}

// -------------------------------------------------------------------- //
// Helpers                                                               //
// -------------------------------------------------------------------- //

func (c *Client) writeJSON(v any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return errors.New("writeJSON: connection closed")
	}
	return c.conn.WriteJSON(v)
}

func generateRandID() string {
	const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 8)
	for i := range b {
		b[i] = chars[rand.Intn(len(chars))]
	}
	return string(b)
}
