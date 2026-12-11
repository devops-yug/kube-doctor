package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/devops-yug/kube-doctor/internal/gitops"
	"github.com/devops-yug/kube-doctor/internal/k8s"
	"github.com/devops-yug/kube-doctor/internal/mcp"
	"github.com/devops-yug/kube-doctor/internal/rag"
	"github.com/devops-yug/kube-doctor/internal/remediation"
	"github.com/devops-yug/kube-doctor/internal/types"
)

func TestAssessMCPCommandGovernance(t *testing.T) {
	// 1. Read-only tools must be auto-permitted
	readOnlyTools := []string{
		mcp.ToolEventsList, mcp.ToolPodsGet, mcp.ToolPodsLog,
		mcp.ToolPodsList, mcp.ToolResourcesGet, mcp.ToolResourcesList,
		mcp.ToolNodesStatsSummary,
	}
	for _, tool := range readOnlyTools {
		a := AssessMCPCommand(tool, map[string]any{"namespace": "prod", "name": "app-0"})
		if a.Policy != types.PolicyAutoRemediate || a.RiskLevel != RiskReadOnly {
			t.Fatalf("expected read-only tool %q to be AUTO_REMEDIATE/READ_ONLY, got %s/%s", tool, a.Policy, a.RiskLevel)
		}
	}

	// 2. Read-only resources_scale (without scale argument) is permitted
	scaleRead := AssessMCPCommand(mcp.ToolResourcesScale, map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment", "namespace": "prod", "name": "web",
	})
	if scaleRead.Policy != types.PolicyAutoRemediate || scaleRead.RiskLevel != RiskReadOnly {
		t.Fatalf("expected read-only resources_scale to be AUTO_REMEDIATE, got %+v", scaleRead)
	}

	// 3. Destructive: delete PVC MUST require approval (P0-CRITICAL / SEV-1)
	pvcDel := AssessMCPCommand(mcp.ToolResourcesDelete, map[string]any{
		"apiVersion": "v1",
		"kind":       "PersistentVolumeClaim",
		"namespace":  "prod",
		"name":       "data-pg-0",
	})
	if pvcDel.Policy != types.PolicyApprovalRequired || pvcDel.RiskLevel != RiskDestructive || pvcDel.Criticality != types.CriticalityP0Critical {
		t.Fatalf("expected delete PVC to be APPROVAL_REQUIRED/DESTRUCTIVE/P0-CRITICAL, got %+v", pvcDel)
	}
	if !strings.Contains(strings.ToLower(pvcDel.Reason), "data loss") {
		t.Fatalf("expected PVC deletion reason to warn about data loss, got %q", pvcDel.Reason)
	}

	// 4. Destructive: pods_delete MUST require approval
	podDel := AssessMCPCommand(mcp.ToolPodsDelete, map[string]any{"namespace": "prod", "name": "api-0"})
	if podDel.Policy != types.PolicyApprovalRequired || podDel.RiskLevel != RiskDestructive {
		t.Fatalf("expected pods_delete to be APPROVAL_REQUIRED/DESTRUCTIVE, got %+v", podDel)
	}

	// 5. High-risk: pods_exec MUST require approval
	podExec := AssessMCPCommand(mcp.ToolPodsExec, map[string]any{"namespace": "prod", "name": "api-0", "command": []string{"sh", "-c", "rm -rf /data"}})
	if podExec.Policy != types.PolicyApprovalRequired || podExec.Criticality != types.CriticalityP0Critical {
		t.Fatalf("expected pods_exec to be APPROVAL_REQUIRED/P0-CRITICAL, got %+v", podExec)
	}

	// 6. Mutating: resources_scale to 0 MUST require P0 approval
	scaleZero := AssessMCPCommand(mcp.ToolResourcesScale, map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment", "namespace": "prod", "name": "web", "scale": 0,
	})
	if scaleZero.Policy != types.PolicyApprovalRequired || scaleZero.Criticality != types.CriticalityP0Critical {
		t.Fatalf("expected scale to 0 to be APPROVAL_REQUIRED/P0-CRITICAL, got %+v", scaleZero)
	}

	// 7. Mutating: resources_create_or_update extracts YAML metadata and requires approval
	yamlApply := AssessMCPCommand(mcp.ToolResourcesCreateOrUpdate, map[string]any{
		"resource": "apiVersion: v1\nkind: ResourceQuota\nmetadata:\n  name: prod-quota\n  namespace: prod\n",
	})
	if yamlApply.Policy != types.PolicyApprovalRequired || yamlApply.TargetKind != "ResourceQuota" || yamlApply.TargetName != "prod-quota" || yamlApply.TargetNamespace != "prod" {
		t.Fatalf("unexpected resources_create_or_update assessment: %+v", yamlApply)
	}

	// 8. Unknown tool fails safe to APPROVAL_REQUIRED
	unknown := AssessMCPCommand("dangerous_custom_tool", map[string]any{"target": "cluster"})
	if unknown.Policy != types.PolicyApprovalRequired {
		t.Fatalf("expected unknown tool to fail-safe to APPROVAL_REQUIRED, got %+v", unknown)
	}
}

func TestGeminiFacilitatorPodErrorInvestigationAndApprovalGate(t *testing.T) {
	t.Setenv("KUBE_SIMULATION_MODE", "true")
	t.Setenv("DISABLE_UPSTREAM_LLM", "true")

	// Track which tools are actually executed on kubernetes-mcp-server
	var mcpMu sync.Mutex
	var executedMCPTools []string
	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var rpcReq struct {
			ID     any `json:"id"`
			Params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&rpcReq)
		mcpMu.Lock()
		executedMCPTools = append(executedMCPTools, rpcReq.Params.Name)
		mcpMu.Unlock()

		var text string
		switch rpcReq.Params.Name {
		case mcp.ToolEventsList:
			text = "Warning FailedMount pod/worker-err-0: unable to mount PVC data-pg-0 (corrupted ext4 journal)"
		case mcp.ToolPodsLog:
			text = "FATAL: ext4 filesystem error on /var/lib/data (PVC data-pg-0); exiting with code 1"
		case mcp.ToolResourcesDelete:
			text = "deleted PersistentVolumeClaim prod/data-pg-0"
		default:
			text = "ok:" + rpcReq.Params.Name
		}

		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      rpcReq.ID,
			"result": map[string]any{
				"content": []map[string]any{{"type": "text", "text": text}},
			},
		})
	}))
	defer mcpSrv.Close()

	// Mock Gemini server performing a 3-round governed investigation:
	// Round 1: Verify pod logs arrived in prompt -> call read-only `events_list`
	// Round 2: Receive events output -> attempt destructive `resources_delete` on PVC `prod/data-pg-0`
	// Round 3: Receive `APPROVAL_REQUIRED` + `approvalId` from kube-doctor -> return final RCA
	var gemRound int
	var capturedApprovalID string
	gemSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-goog-api-key") != "test-gemini-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var req geminiRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("invalid gemini request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		gemRound++

		switch gemRound {
		case 1:
			// Verify pod logs were passed to Gemini
			if len(req.Contents) == 0 || !strings.Contains(req.Contents[0].Parts[0].Text, "corrupted ext4 journal") {
				t.Errorf("expected pod logs in Gemini prompt, got: %+v", req.Contents)
			}
			_ = json.NewEncoder(w).Encode(geminiResponse{
				Candidates: []struct {
					Content      geminiContent `json:"content"`
					FinishReason string        `json:"finishReason"`
				}{{
					Content: geminiContent{
						Role: "model",
						Parts: []geminiPart{{
							FunctionCall: &geminiFunctionCall{
								Name: mcp.ToolEventsList,
								Args: map[string]any{"namespace": "prod", "fieldSelector": "involvedObject.name=worker-err-0"},
							},
						}},
					},
				}},
			})

		case 2:
			// Request destructive delete PVC -> kube-doctor MUST intercept and gate it!
			_ = json.NewEncoder(w).Encode(geminiResponse{
				Candidates: []struct {
					Content      geminiContent `json:"content"`
					FinishReason string        `json:"finishReason"`
				}{{
					Content: geminiContent{
						Role: "model",
						Parts: []geminiPart{{
							FunctionCall: &geminiFunctionCall{
								Name: mcp.ToolResourcesDelete,
								Args: map[string]any{
									"apiVersion": "v1",
									"kind":       "PersistentVolumeClaim",
									"namespace":  "prod",
									"name":       "data-pg-0",
								},
							},
						}},
					},
				}},
			})

		default:
			// Verify kube-doctor returned APPROVAL_REQUIRED with an approvalId instead of executing
			lastTurn := req.Contents[len(req.Contents)-1]
			if len(lastTurn.Parts) == 0 || lastTurn.Parts[0].FunctionResponse == nil {
				t.Errorf("expected functionResponse in round 3, got %+v", lastTurn)
			} else {
				respMap := lastTurn.Parts[0].FunctionResponse.Response
				if respMap["status"] != "APPROVAL_REQUIRED" || respMap["executed"] != false {
					t.Errorf("expected APPROVAL_REQUIRED and executed=false, got %+v", respMap)
				}
				capturedApprovalID, _ = respMap["approvalId"].(string)
			}
			_ = json.NewEncoder(w).Encode(geminiResponse{
				Candidates: []struct {
					Content      geminiContent `json:"content"`
					FinishReason string        `json:"finishReason"`
				}{{
					Content: geminiContent{
						Role: "model",
						Parts: []geminiPart{{
							Text: "Root Cause: Pod prod/worker-err-0 entered Error status due to corrupted ext4 journal on PVC prod/data-pg-0. Deletion of PVC prod/data-pg-0 was staged for human approval under " + capturedApprovalID + ".",
						}},
					},
				}},
			})
		}
	}))
	defer gemSrv.Close()

	t.Setenv("GEMINI_API_KEY", "test-gemini-key")
	t.Setenv("GEMINI_BASE_URL", gemSrv.URL)
	t.Setenv("GEMINI_MODEL", "gemini-2.5-flash")
	t.Setenv("LLM_PROVIDER", "gemini")

	ragEng := rag.NewEngine("")
	kc := k8s.NewClient()
	gm := gitops.NewManager(kc)
	mcpClient := mcp.NewK8sMCPClient()
	mcpClient.SetServerURL(mcpSrv.URL)

	remEng := remediation.NewEngine(kc, gm, mcpClient)
	eng := NewEngine(ragEng, remEng, kc)
	eng.SetK8sMCPClient(mcpClient)

	if !eng.IsGeminiEnabled() {
		t.Fatal("expected Gemini to be enabled")
	}

	ctx := context.Background()
	ev := types.DiagnosticEvent{
		Namespace:     "prod",
		PodName:       "worker-err-0",
		ContainerName: "worker",
		ExitCode:      1,
		Reason:        "Error",
		Message:       "Pod terminated with Error status",
		PodLogs:       "FATAL: corrupted ext4 journal on /var/lib/data (PVC data-pg-0)",
	}

	assess, reasoning, err := eng.DiagnoseAndRemediateEvent(ctx, ev)
	if err != nil {
		t.Fatalf("DiagnoseAndRemediateEvent failed: %v", err)
	}
	if assess.IssueType != types.IssuePodError {
		t.Fatalf("expected IssuePodError, got %s", assess.IssueType)
	}
	if capturedApprovalID == "" {
		t.Fatal("expected kube-doctor to generate an approvalId for blocked PVC delete")
	}
	if !strings.Contains(reasoning, capturedApprovalID) {
		t.Fatalf("expected Gemini final reasoning to include approvalId %s, got: %q", capturedApprovalID, reasoning)
	}
	if len(assess.MCPCommandTrace) != 2 {
		t.Fatalf("expected 2 MCP command trace entries, got %d: %+v", len(assess.MCPCommandTrace), assess.MCPCommandTrace)
	}
	if !assess.MCPCommandTrace[0].Executed || assess.MCPCommandTrace[0].ToolName != mcp.ToolEventsList {
		t.Fatalf("expected first trace to be executed events_list, got %+v", assess.MCPCommandTrace[0])
	}
	if assess.MCPCommandTrace[1].Executed || assess.MCPCommandTrace[1].ToolName != mcp.ToolResourcesDelete || assess.MCPCommandTrace[1].ApprovalID != capturedApprovalID {
		t.Fatalf("expected second trace to be blocked resources_delete with approvalId %s, got %+v", capturedApprovalID, assess.MCPCommandTrace[1])
	}

	// Confirm resources_delete was NOT executed on the MCP server before approval!
	mcpMu.Lock()
	for _, tool := range executedMCPTools {
		if tool == mcp.ToolResourcesDelete {
			mcpMu.Unlock()
			t.Fatalf("SECURITY VIOLATION: resources_delete was executed BEFORE human approval! executed=%v", executedMCPTools)
		}
	}
	mcpMu.Unlock()

	// Now simulate human approval -> kube-doctor MUST execute resources_delete via MCP!
	approvedReq, err := gm.ApproveAndExecute(ctx, capturedApprovalID, "sre-admin", remEng.ExecuteApprovedAction)
	if err != nil {
		t.Fatalf("ApproveAndExecute failed: %v", err)
	}
	if approvedReq.Status != "APPROVED" {
		t.Fatalf("expected APPROVED status, got %s", approvedReq.Status)
	}

	mcpMu.Lock()
	foundDeleteAfterApproval := false
	for _, tool := range executedMCPTools {
		if tool == mcp.ToolResourcesDelete {
			foundDeleteAfterApproval = true
		}
	}
	mcpMu.Unlock()
	if !foundDeleteAfterApproval {
		t.Fatalf("expected resources_delete to execute AFTER human approval, executed=%v", executedMCPTools)
	}
}

func TestBuildGeminiMCPToolDeclarationsNoEmptyObjectProperties(t *testing.T) {
	decls := buildGeminiMCPToolDeclarations()
	if len(decls) == 0 {
		t.Fatal("expected non-empty Gemini MCP tool declarations")
	}
	foundNamespacesList := false
	for _, d := range decls {
		if d.Name == mcp.ToolNamespacesList {
			foundNamespacesList = true
			if d.Parameters != nil {
				t.Fatalf("expected %s to omit Parameters (Gemini rejects OBJECT with empty properties), got %#v", d.Name, d.Parameters)
			}
		}
		if d.Parameters != nil {
			if tp, _ := d.Parameters["type"].(string); tp == "OBJECT" {
				if props, _ := d.Parameters["properties"].(map[string]any); len(props) == 0 {
					t.Fatalf("tool %q has OBJECT parameters with empty properties, which Gemini v1beta rejects with HTTP 400", d.Name)
				}
			}
		}
	}
	if !foundNamespacesList {
		t.Fatalf("expected %s in tool declarations", mcp.ToolNamespacesList)
	}
}

func TestCommandGuardAndGeminiHelpersCoverage(t *testing.T) {
	// intArg branches
	for _, tc := range []struct {
		v    any
		want int
		ok   bool
	}{
		{42, 42, true},
		{int64(7), 7, true},
		{float64(9), 9, true},
		{json.Number("12"), 12, true},
		{"bad", 0, false},
		{nil, 0, false},
	} {
		got, ok := intArg(map[string]any{"x": tc.v}, "x")
		if ok != tc.ok || got != tc.want {
			t.Fatalf("intArg(%v) = (%d, %v), want (%d, %v)", tc.v, got, ok, tc.want, tc.ok)
		}
	}

	if formatTarget("", "node-1") != "node-1" || formatTarget("ns", "") != "ns/<unnamed>" || formatTarget("", "") != "<unspecified>" {
		t.Fatal("unexpected formatTarget results")
	}
	if !isCriticalNamespace("kube-system") || isCriticalNamespace("app-prod") {
		t.Fatal("unexpected isCriticalNamespace results")
	}
	if !isHighImpactMutationKind("Node") || !isHighImpactMutationKind("ResourceQuota") || isHighImpactMutationKind("ConfigMap") {
		t.Fatal("unexpected isHighImpactMutationKind results")
	}

	contents := buildGeminiContents([]types.ChatMessage{
		{Role: "system", Content: "sys"},
		{Role: "user", Content: "   "},
		{Role: "user", Content: "hi"},
		{Role: "assistant", Content: "hello"},
	})
	if len(contents) != 2 || contents[0].Role != "user" || contents[1].Role != "model" {
		t.Fatalf("unexpected buildGeminiContents: %+v", contents)
	}

	// invokeGeminiGenerateContent error paths (HTTP 400 and API error body)
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/http400/models/m:generateContent" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`bad request`))
			return
		}
		_, _ = w.Write([]byte(`{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","message":"quota"}}`))
	}))
	defer errSrv.Close()

	t.Setenv("GEMINI_API_KEY", "k")
	t.Setenv("GEMINI_BASE_URL", errSrv.URL+"/http400")
	t.Setenv("GEMINI_MODEL", "m")
	t.Setenv("GEMINI_MAX_TOOL_ROUNDS", "20") // tests cap at 10
	eng := NewEngine(rag.NewEngine(""), remediation.NewEngine(k8s.NewClient(), gitops.NewManager(k8s.NewClient())))
	if _, err := eng.invokeGeminiGenerateContent(context.Background(), geminiRequest{}); err == nil {
		t.Fatal("expected HTTP 400 error from invokeGeminiGenerateContent")
	}
	eng.geminiConfig.BaseURL = errSrv.URL
	if _, err := eng.invokeGeminiGenerateContent(context.Background(), geminiRequest{}); err == nil {
		t.Fatal("expected API error from invokeGeminiGenerateContent")
	}

	// executeReadOnlyMCPCommand live K8s API fallback for pods_log
	k8sSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("pod log output"))
	}))
	defer k8sSrv.Close()
	t.Setenv("KUBE_API_SERVER", k8sSrv.URL)
	t.Setenv("KUBE_BEARER_TOKEN", "tok")
	t.Setenv("KUBE_SIMULATION_MODE", "false")
	liveKC := k8s.NewClient()
	engLive := NewEngine(rag.NewEngine(""), remediation.NewEngine(liveKC, gitops.NewManager(liveKC)), liveKC)
	out, err := engLive.executeReadOnlyMCPCommand(context.Background(), mcp.ToolPodsLog, map[string]any{"namespace": "prod", "name": "p1", "tail": 10})
	if err != nil || out != "pod log output" {
		t.Fatalf("expected live pods_log fallback, got %q (%v)", out, err)
	}

	// DiagnoseAndRemediateEvent with Gemini enabled
	gemOKSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"candidates": []map[string]any{
				{
					"content": map[string]any{
						"role":  "model",
						"parts": []map[string]any{{"text": "Root cause: ConfigMap worker-config has invalid DB_HOST."}},
					},
				},
			},
			"usageMetadata": map[string]int{"promptTokenCount": 10, "candidatesTokenCount": 5, "totalTokenCount": 15},
		})
	}))
	defer gemOKSrv.Close()
	t.Setenv("GEMINI_BASE_URL", gemOKSrv.URL)
	t.Setenv("KUBE_SIMULATION_MODE", "true")
	simKC := k8s.NewClient()
	gemOK := NewEngine(rag.NewEngine(""), remediation.NewEngine(simKC, gitops.NewManager(simKC)), simKC)
	assess, analysis, err := gemOK.DiagnoseAndRemediateEvent(context.Background(), types.DiagnosticEvent{
		Namespace: "error-demo",
		PodName:   "error-demo-worker",
		ExitCode:  1,
		Reason:    "Error",
		PodLogs:   "FATAL: invalid DB_HOST",
	})
	if err != nil || assess == nil || !strings.Contains(analysis, "ConfigMap worker-config") {
		t.Fatalf("DiagnoseAndRemediateEvent with Gemini failed: err=%v analysis=%q", err, analysis)
	}

	// Per-request Gemini model override via ChatCompletionRequest.Model
	var requestedPath string
	overrideSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestedPath = r.URL.Path
		_ = json.NewEncoder(w).Encode(map[string]any{
			"candidates": []map[string]any{
				{"content": map[string]any{"role": "model", "parts": []map[string]any{{"text": "ok"}}}},
			},
		})
	}))
	defer overrideSrv.Close()
	t.Setenv("GEMINI_BASE_URL", overrideSrv.URL)
	gemOverride := NewEngine(rag.NewEngine(""), remediation.NewEngine(simKC, gitops.NewManager(simKC)), simKC)
	chatResp, err := gemOverride.ChatCompletion(context.Background(), types.ChatCompletionRequest{
		Model:    "gemini-2.5-pro",
		Messages: []types.ChatMessage{{Role: "user", Content: "check cluster"}},
	})
	if err != nil || chatResp.Model != "gemini-2.5-pro" || requestedPath != "/models/gemini-2.5-pro:generateContent" {
		t.Fatalf("expected per-request gemini-2.5-pro override, got model=%q path=%q err=%v", chatResp.Model, requestedPath, err)
	}
}
