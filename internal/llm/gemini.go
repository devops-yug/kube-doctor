package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/devops-yug/kube-doctor/internal/mcp"
	"github.com/devops-yug/kube-doctor/internal/rag"
	"github.com/devops-yug/kube-doctor/internal/types"
)

const (
	DefaultGeminiBaseURL = "https://generativelanguage.googleapis.com/v1beta"
	DefaultGeminiModel   = "gemini-2.5-flash"
	DefaultMaxToolRounds = 6
)

// GeminiSystemPrompt instructs Gemini when kube-doctor acts as the governed MCP facilitator/intermediary.
const GeminiSystemPrompt = `You are an expert Kubernetes (>= 1.35) and Red Hat OpenShift (>= 4.22) Site Reliability Engineer working through kube-doctor as your governed MCP facilitator.

How kube-doctor mediates your commands:
1. You have access to Kubernetes cluster tools backed by containers/kubernetes-mcp-server (pods_get, pods_log, events_list, resources_get, resources_list, nodes_stats_summary, resources_create_or_update, resources_scale, resources_delete, pods_delete, pods_exec).
2. Read-only diagnostic tools (pods_get, pods_log, events_list, resources_get, resources_list, pods_list, pods_top, nodes_stats_summary) are executed immediately by kube-doctor and their output is returned to you.
3. Mutating or destructive commands (such as resources_delete on a PersistentVolumeClaim, pods_delete, pods_exec, resources_scale, or resources_create_or_update) are NEVER executed blindly: kube-doctor intercepts them, assesses their risk, creates a RemediationRequest approval gate, and returns APPROVAL_REQUIRED with an approvalId.
4. When investigating a Pod in Error status:
   - Analyze the provided pod logs and events first.
   - Use read-only MCP tools to gather any additional missing context (pod spec, events, parent Deployment/StatefulSet/Job, ConfigMap/Secret references, PVC status).
   - Provide a clear Root Cause Analysis grounded in the actual logs and cluster state.
   - If a mutating or destructive remediation is needed (e.g. deleting a stuck PVC, deleting/recreating a pod, updating a manifest), invoke the corresponding MCP tool so kube-doctor can assess it and stage an approval request, then clearly explain the Approval ID and risks to the operator.
5. Kubernetes Pod Immutability Rules:
   - Never rely on in-place updates to immutable Pod spec fields (spec.containers[*].command, args, env, volumeMounts, volumes, restartPolicy) because Kubernetes rejects in-place Pod spec changes.
   - If the Pod is owned by a Deployment, StatefulSet, DaemonSet, or Job, update the owning workload (or referenced ConfigMap/Secret) instead of the Pod directly.
   - If the Pod is a standalone Pod (ownerKind=Pod), fix any broken ConfigMap/PVC first; when recreating a standalone Pod, omit server-managed fields (uid, resourceVersion, creationTimestamp, status) or stage pods_delete.`

// --- Gemini REST API wire types (pure Go stdlib, zero external SDK dependencies) ---

type geminiRequest struct {
	SystemInstruction *geminiContent          `json:"systemInstruction,omitempty"`
	Contents          []geminiContent         `json:"contents"`
	Tools             []geminiTool            `json:"tools,omitempty"`
	GenerationConfig  *geminiGenerationConfig `json:"generationConfig,omitempty"`
}

type geminiGenerationConfig struct {
	Temperature     float64 `json:"temperature,omitempty"`
	MaxOutputTokens int     `json:"maxOutputTokens,omitempty"`
}

type geminiContent struct {
	Role  string       `json:"role,omitempty"` // "user" or "model"
	Parts []geminiPart `json:"parts"`
}

type geminiPart struct {
	Text             string                  `json:"text,omitempty"`
	Thought          bool                    `json:"thought,omitempty"`
	ThoughtSignature string                  `json:"thoughtSignature,omitempty"`
	FunctionCall     *geminiFunctionCall     `json:"functionCall,omitempty"`
	FunctionResponse *geminiFunctionResponse `json:"functionResponse,omitempty"`
}

type geminiFunctionCall struct {
	Name string         `json:"name"`
	Args map[string]any `json:"args,omitempty"`
}

type geminiFunctionResponse struct {
	Name     string         `json:"name"`
	Response map[string]any `json:"response"`
}

type geminiTool struct {
	FunctionDeclarations []geminiFunctionDeclaration `json:"functionDeclarations"`
}

type geminiFunctionDeclaration struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters,omitempty"`
}

type geminiResponse struct {
	Candidates []struct {
		Content      geminiContent `json:"content"`
		FinishReason string        `json:"finishReason"`
	} `json:"candidates"`
	UsageMetadata struct {
		PromptTokenCount     int `json:"promptTokenCount"`
		CandidatesTokenCount int `json:"candidatesTokenCount"`
		TotalTokenCount      int `json:"totalTokenCount"`
	} `json:"usageMetadata"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Status  string `json:"status"`
	} `json:"error,omitempty"`
}

// GeminiConfig holds runtime configuration for the Gemini facilitator backend.
type GeminiConfig struct {
	APIKey        string
	Model         string
	BaseURL       string
	MaxToolRounds int
}

func loadGeminiConfigFromEnv() GeminiConfig {
	baseURL := strings.TrimRight(strings.TrimSpace(os.Getenv("GEMINI_BASE_URL")), "/")
	if baseURL == "" {
		baseURL = DefaultGeminiBaseURL
	}
	model := strings.TrimSpace(os.Getenv("GEMINI_MODEL"))
	if model == "" {
		model = DefaultGeminiModel
	}
	maxRounds := DefaultMaxToolRounds
	if v := strings.TrimSpace(os.Getenv("GEMINI_MAX_TOOL_ROUNDS")); v != "" {
		if parsed, err := strconv.Atoi(v); err == nil && parsed > 0 {
			if parsed > 10 {
				parsed = 10
			}
			maxRounds = parsed
		}
	}
	return GeminiConfig{
		APIKey:        strings.TrimSpace(os.Getenv("GEMINI_API_KEY")),
		Model:         model,
		BaseURL:       baseURL,
		MaxToolRounds: maxRounds,
	}
}

// GeminiFacilitatorResult contains the final Gemini analysis along with all governed
// MCP command traces and any approval-gated remediation actions staged during the session.
type GeminiFacilitatorResult struct {
	Text          string
	StagedActions []types.RemediationAction
	CommandTrace  []types.MCPCommandExecution
	PromptTokens  int
	OutputTokens  int
	TotalTokens   int
}

// IsGeminiEnabled returns true when Gemini is configured and selected by LLM_PROVIDER.
func (e *Engine) IsGeminiEnabled() bool {
	if e.geminiConfig.APIKey == "" {
		return false
	}
	provider := strings.ToLower(strings.TrimSpace(e.llmProvider))
	return provider == "" || provider == "auto" || provider == "gemini"
}

// callGeminiWithMCPFacilitator runs a multi-turn Gemini function-calling loop where
// kube-doctor acts as the governed intermediary between Gemini and containers/kubernetes-mcp-server.
// Every tool call requested by Gemini is assessed via AssessMCPCommand before execution:
//   - Read-only commands execute immediately via MCP and return their output to Gemini.
//   - Destructive/mutating commands (e.g. delete PVC) are intercepted, staged for approval
//     via gitopsManager, and NOT executed until a human approves them.
func (e *Engine) callGeminiWithMCPFacilitator(
	ctx context.Context,
	messages []types.ChatMessage,
	ragDocs []rag.Document,
	assessment *types.TriageAssessment,
	ev *types.DiagnosticEvent,
	modelOverride ...string,
) (*GeminiFacilitatorResult, error) {
	if e.geminiConfig.APIKey == "" {
		return nil, fmt.Errorf("GEMINI_API_KEY is not configured")
	}
	activeModel := e.geminiConfig.Model
	if len(modelOverride) > 0 && strings.TrimSpace(modelOverride[0]) != "" {
		activeModel = strings.TrimSpace(modelOverride[0])
	}

	var sysBuilder strings.Builder
	sysBuilder.WriteString(GeminiSystemPrompt)
	if len(ragDocs) > 0 {
		sysBuilder.WriteString("\n\nRetrieved Kubernetes >= 1.35 / OpenShift >= 4.22 Runbooks:\n")
		for _, d := range ragDocs {
			sysBuilder.WriteString(fmt.Sprintf("- [%s] (%s): %s\n", d.Title, d.Version, d.Content))
		}
	}
	if assessment != nil {
		if b, err := json.MarshalIndent(assessment, "", "  "); err == nil {
			sysBuilder.WriteString("\nInitial kube-doctor Triage Assessment:\n")
			sysBuilder.WriteString(string(b))
			sysBuilder.WriteString("\n")
		}
	}

	contents := buildGeminiContents(messages)
	if len(contents) == 0 {
		contents = []geminiContent{{Role: "user", Parts: []geminiPart{{Text: "Inspect cluster health and report findings."}}}}
	}

	tools := []geminiTool{{FunctionDeclarations: buildGeminiMCPToolDeclarations()}}

	maxRounds := e.geminiConfig.MaxToolRounds
	if maxRounds <= 0 {
		maxRounds = DefaultMaxToolRounds
	}

	res := &GeminiFacilitatorResult{}
	issueType := types.IssuePodError
	if assessment != nil && assessment.IssueType != "" {
		issueType = assessment.IssueType
	}

	for round := 0; round < maxRounds; round++ {
		log.Printf("[LLM/GEMINI] Invoking model=%s round=%d/%d tools=%d", activeModel, round+1, maxRounds, len(tools[0].FunctionDeclarations))
		gemReq := geminiRequest{
			SystemInstruction: &geminiContent{
				Parts: []geminiPart{{Text: sysBuilder.String()}},
			},
			Contents: contents,
			Tools:    tools,
			GenerationConfig: &geminiGenerationConfig{
				Temperature: 0.2,
			},
		}

		gemResp, err := e.invokeGeminiGenerateContent(ctx, gemReq, activeModel)
		if err != nil {
			return nil, err
		}

		res.PromptTokens += gemResp.UsageMetadata.PromptTokenCount
		res.OutputTokens += gemResp.UsageMetadata.CandidatesTokenCount
		res.TotalTokens += gemResp.UsageMetadata.TotalTokenCount

		if len(gemResp.Candidates) == 0 {
			return nil, fmt.Errorf("gemini returned no candidates")
		}

		candContent := gemResp.Candidates[0].Content
		if candContent.Role == "" {
			candContent.Role = "model"
		}

		var textParts []string
		var funcCalls []geminiFunctionCall
		for _, p := range candContent.Parts {
			if p.Text != "" && !p.Thought {
				textParts = append(textParts, p.Text)
			}
			if p.FunctionCall != nil && p.FunctionCall.Name != "" {
				funcCalls = append(funcCalls, *p.FunctionCall)
			}
		}

		// If Gemini produced a final answer with no tool calls, we're done!
		if len(funcCalls) == 0 {
			res.Text = strings.TrimSpace(strings.Join(textParts, "\n"))
			log.Printf("[LLM/GEMINI] Completed model=%s tokens=%d toolCalls=%d stagedApprovals=%d", activeModel, res.TotalTokens, len(res.CommandTrace), len(res.StagedActions))
			return res, nil
		}

		// Append Gemini's tool-call turn to conversation history
		contents = append(contents, candContent)

		// Act as governed intermediary for every requested MCP command
		var responseParts []geminiPart
		for _, fc := range funcCalls {
			cmdAssess := AssessMCPCommand(fc.Name, fc.Args)
			trace := types.MCPCommandExecution{
				Timestamp: time.Now().UTC(),
				ToolName:  fc.Name,
				Arguments: fc.Args,
				RiskLevel: cmdAssess.RiskLevel,
				Policy:    cmdAssess.Policy,
				Reason:    cmdAssess.Reason,
			}

			var fnResp map[string]any
			if cmdAssess.Policy == types.PolicyAutoRemediate {
				// Safe read-only command: execute via MCP server and return output to Gemini
				log.Printf("[LLM/GEMINI] Executing read-only MCP tool %q (risk=%s)", fc.Name, cmdAssess.RiskLevel)
				output, execErr := e.executeReadOnlyMCPCommand(ctx, fc.Name, fc.Args)
				trace.Executed = true
				if execErr != nil {
					trace.OutputPreview = truncateStr("ERROR: "+execErr.Error(), 300)
					fnResp = map[string]any{
						"status":    "ERROR",
						"executed":  true,
						"riskLevel": cmdAssess.RiskLevel,
						"error":     execErr.Error(),
					}
				} else {
					trace.OutputPreview = truncateStr(output, 300)
					fnResp = map[string]any{
						"status":    "EXECUTED",
						"executed":  true,
						"riskLevel": cmdAssess.RiskLevel,
						"output":    truncateStr(output, 4000),
					}
				}
			} else {
				// Destructive or mutating command: DO NOT execute! Stage for human approval.
				trace.Executed = false
				stagedAct, approvalID, crdName, prURL := e.stageApprovalForMCPCommand(ctx, cmdAssess, issueType, ev)
				log.Printf("[LLM/GEMINI] Intercepted %s MCP tool %q -> staged approvalId=%s (%s)", cmdAssess.RiskLevel, fc.Name, approvalID, cmdAssess.Reason)
				trace.ApprovalID = approvalID
				trace.OutputPreview = fmt.Sprintf("BLOCKED (%s): staged approvalId=%s", cmdAssess.RiskLevel, approvalID)
				if stagedAct != nil {
					res.StagedActions = append(res.StagedActions, *stagedAct)
				}
				fnResp = map[string]any{
					"status":      "APPROVAL_REQUIRED",
					"executed":    false,
					"riskLevel":   cmdAssess.RiskLevel,
					"criticality": string(cmdAssess.Criticality),
					"severity":    string(cmdAssess.Severity),
					"approvalId":  approvalID,
					"crdName":     crdName,
					"gitOpsPrUrl": prURL,
					"reason":      cmdAssess.Reason,
					"message":     "Command was intercepted by kube-doctor governance guard and NOT executed. An approval request has been created. Inform the operator of the approvalId and why this action is recommended.",
				}
			}

			res.CommandTrace = append(res.CommandTrace, trace)
			responseParts = append(responseParts, geminiPart{
				FunctionResponse: &geminiFunctionResponse{
					Name:     fc.Name,
					Response: fnResp,
				},
			})
		}

		contents = append(contents, geminiContent{
			Role:  "user",
			Parts: responseParts,
		})
	}

	// If max rounds reached while Gemini was still issuing tool calls, ask for a final summary without tools.
	finalReq := geminiRequest{
		SystemInstruction: &geminiContent{
			Parts: []geminiPart{{Text: sysBuilder.String()}},
		},
		Contents: append(contents, geminiContent{
			Role:  "user",
			Parts: []geminiPart{{Text: "Please provide your final root cause analysis and remediation summary based on the telemetry and governance decisions above."}},
		}),
		GenerationConfig: &geminiGenerationConfig{
			Temperature: 0.2,
		},
	}
	if finalResp, err := e.invokeGeminiGenerateContent(ctx, finalReq, activeModel); err == nil && len(finalResp.Candidates) > 0 {
		var parts []string
		for _, p := range finalResp.Candidates[0].Content.Parts {
			if p.Text != "" {
				parts = append(parts, p.Text)
			}
		}
		res.Text = strings.TrimSpace(strings.Join(parts, "\n"))
	}
	return res, nil
}

func (e *Engine) executeReadOnlyMCPCommand(ctx context.Context, toolName string, args map[string]any) (string, error) {
	// For pods_log on a live cluster when MCP client is simulated, prefer live K8s API logs
	if toolName == mcp.ToolPodsLog && e.k8sClient != nil && !e.k8sClient.IsSimulated() &&
		(e.k8sMCPClient == nil || e.k8sMCPClient.IsSimulated()) {
		ns := nonEmptyOrDefault(stringArg(args, "namespace"), "default")
		pod := stringArg(args, "name")
		ctr := stringArg(args, "container")
		prev, _ := args["previous"].(bool)
		tail, _ := intArg(args, "tail")
		return e.k8sClient.GetPodLogs(ctx, ns, pod, ctr, prev, tail)
	}
	if e.k8sMCPClient != nil {
		return e.k8sMCPClient.CallTool(ctx, toolName, args)
	}
	return "", fmt.Errorf("kubernetes-mcp-server client not configured")
}

func (e *Engine) stageApprovalForMCPCommand(
	ctx context.Context,
	cmdAssess CommandAssessment,
	issueType types.IssueType,
	ev *types.DiagnosticEvent,
) (*types.RemediationAction, string, string, string) {
	payloadBytes, _ := json.Marshal(map[string]any{
		"toolName":  cmdAssess.ToolName,
		"arguments": cmdAssess.Arguments,
	})

	ns := cmdAssess.TargetNamespace
	if ns == "" && ev != nil && ev.Namespace != "" {
		ns = ev.Namespace
	}
	if ns == "" {
		ns = "default"
	}
	targetName := nonEmptyOrDefault(cmdAssess.TargetName, "cluster-resource")
	targetKind := nonEmptyOrDefault(cmdAssess.TargetKind, "Resource")
	targetAPI := nonEmptyOrDefault(cmdAssess.TargetAPIVersion, "v1")

	act := types.RemediationAction{
		ActionID:         fmt.Sprintf("act-mcp-%s-%d", strings.ReplaceAll(cmdAssess.ToolName, "_", "-"), time.Now().UnixNano()),
		StepOrder:        1,
		TargetAPIVersion: targetAPI,
		TargetKind:       targetKind,
		TargetNamespace:  ns,
		TargetName:       targetName,
		Operation:        "MCP_TOOL_" + strings.ToUpper(cmdAssess.ToolName),
		Policy:           types.PolicyApprovalRequired,
		PatchPayload:     string(payloadBytes),
		GitOpsFilePath:   fmt.Sprintf("clusters/ocp-4.22/namespaces/%s/mcp-%s-%s.json", ns, strings.ToLower(targetKind), targetName),
		Description:      fmt.Sprintf("Gemini requested MCP tool %q on %s %s/%s: %s", cmdAssess.ToolName, targetKind, ns, targetName, cmdAssess.Reason),
		Status:           "PENDING_APPROVAL",
	}
	if ev != nil && ev.ClusterID != "" {
		act.ClusterID = ev.ClusterID
	}

	if e.remediationEngine != nil && e.remediationEngine.GitOpsManager() != nil {
		approvalReq, err := e.remediationEngine.GitOpsManager().CreateApprovalRequest(
			ctx,
			issueType,
			cmdAssess.Criticality,
			cmdAssess.Severity,
			cmdAssess.Reason,
			act,
			nil,
		)
		if err == nil && approvalReq != nil {
			staged := approvalReq.Action
			return &staged, approvalReq.ID, approvalReq.CRDName, approvalReq.GitOpsPRURL
		}
	}

	fallbackID := fmt.Sprintf("appr-mcp-%d", time.Now().UnixNano())
	act.ApprovalID = fallbackID
	return &act, fallbackID, "", ""
}

func (e *Engine) invokeGeminiGenerateContent(ctx context.Context, payload geminiRequest, modelOverride ...string) (*geminiResponse, error) {
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	model := e.geminiConfig.Model
	if len(modelOverride) > 0 && strings.TrimSpace(modelOverride[0]) != "" {
		model = strings.TrimSpace(modelOverride[0])
	}
	endpoint := fmt.Sprintf("%s/models/%s:generateContent", e.geminiConfig.BaseURL, model)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("x-goog-api-key", e.geminiConfig.APIKey)

	resp, err := e.httpClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("gemini API HTTP %d: %s", resp.StatusCode, truncateStr(string(respBytes), 400))
	}

	var out geminiResponse
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return nil, fmt.Errorf("failed to decode gemini response: %w", err)
	}
	if out.Error != nil {
		return nil, fmt.Errorf("gemini API error (%d %s): %s", out.Error.Code, out.Error.Status, out.Error.Message)
	}
	return &out, nil
}

func buildGeminiContents(messages []types.ChatMessage) []geminiContent {
	var out []geminiContent
	for _, m := range messages {
		if strings.TrimSpace(m.Content) == "" {
			continue
		}
		role := "user"
		switch strings.ToLower(m.Role) {
		case "assistant", "model":
			role = "model"
		case "system":
			continue
		default:
			role = "user"
		}
		out = append(out, geminiContent{
			Role:  role,
			Parts: []geminiPart{{Text: m.Content}},
		})
	}
	return out
}

// buildGeminiMCPToolDeclarations converts containers/kubernetes-mcp-server schemas
// into Gemini REST API functionDeclarations.
func buildGeminiMCPToolDeclarations() []geminiFunctionDeclaration {
	schemas := mcp.ExportedToolSchemas()
	decls := make([]geminiFunctionDeclaration, 0, len(schemas))
	for _, s := range schemas {
		name, _ := s["name"].(string)
		desc, _ := s["description"].(string)
		inputSchema, _ := s["inputSchema"].(map[string]any)
		params := convertJSONSchemaToGeminiSchema(inputSchema)
		// Gemini v1beta rejects OBJECT schemas with empty properties (HTTP 400 INVALID_ARGUMENT).
		// Omit parameters entirely for zero-argument functions (e.g. namespaces_list).
		if t, _ := params["type"].(string); t == "OBJECT" {
			if props, _ := params["properties"].(map[string]any); len(props) == 0 {
				params = nil
			}
		}
		decls = append(decls, geminiFunctionDeclaration{
			Name:        name,
			Description: desc,
			Parameters:  params,
		})
	}
	return decls
}

func convertJSONSchemaToGeminiSchema(schema map[string]any) map[string]any {
	if schema == nil {
		return map[string]any{"type": "OBJECT", "properties": map[string]any{}}
	}
	out := map[string]any{}
	if t, ok := schema["type"].(string); ok {
		out["type"] = strings.ToUpper(t)
	}
	if d, ok := schema["description"].(string); ok && d != "" {
		out["description"] = d
	}
	if req, ok := schema["required"]; ok {
		out["required"] = req
	}
	if props, ok := schema["properties"].(map[string]any); ok {
		gProps := make(map[string]any, len(props))
		for k, v := range props {
			if vm, ok := v.(map[string]any); ok {
				gProps[k] = convertJSONSchemaToGeminiSchema(vm)
			}
		}
		out["properties"] = gProps
	}
	if items, ok := schema["items"].(map[string]any); ok {
		out["items"] = convertJSONSchemaToGeminiSchema(items)
	}
	return out
}
