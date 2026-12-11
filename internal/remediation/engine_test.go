package remediation

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/devops-yug/kube-doctor/internal/gitops"
	"github.com/devops-yug/kube-doctor/internal/k8s"
	"github.com/devops-yug/kube-doctor/internal/types"
)

type mockMCPExecutor struct {
	calledTools    []string
	calledArgs     []map[string]any
	failFirstApply bool
	applyAttempts  int
}

func (m *mockMCPExecutor) CallTool(ctx context.Context, toolName string, arguments map[string]any) (string, error) {
	m.calledTools = append(m.calledTools, toolName)
	m.calledArgs = append(m.calledArgs, arguments)
	if m.failFirstApply && toolName == "resources_create_or_update" {
		m.applyAttempts++
		if m.applyAttempts == 1 {
			return "", fmt.Errorf(`Pod "error-demo-worker" is invalid: spec: Forbidden: pod updates may not change fields other than spec.containers[*].image`)
		}
	}
	return "ok:" + toolName, nil
}
func (m *mockMCPExecutor) GetPod(ctx context.Context, namespace, name string) (string, error) {
	return "pod", nil
}
func (m *mockMCPExecutor) GetPodLogs(ctx context.Context, namespace, name, container string, previous bool, tail int) (string, error) {
	return "logs", nil
}
func (m *mockMCPExecutor) GetNodeStatsSummary(ctx context.Context, nodeName string) (string, error) {
	return "stats", nil
}
func (m *mockMCPExecutor) ListEvents(ctx context.Context, namespace, fieldSelector string) (string, error) {
	return "events", nil
}
func (m *mockMCPExecutor) GetResource(ctx context.Context, apiVersion, kind, namespace, name string) (string, error) {
	return "res", nil
}
func (m *mockMCPExecutor) CreateOrUpdateResource(ctx context.Context, resourceYAMLOrJSON string) (string, error) {
	return "applied", nil
}
func (m *mockMCPExecutor) ScaleResource(ctx context.Context, apiVersion, kind, namespace, name string, scale int) (string, error) {
	return "scaled", nil
}

func TestRemediationEngineAllScenariosAndDecisions(t *testing.T) {
	t.Setenv("KUBE_SIMULATION_MODE", "true")
	t.Setenv("DISABLE_UPSTREAM_LLM", "true")

	kc := k8s.NewClient()
	gm := gitops.NewManager(kc)
	mcpClient := &mockMCPExecutor{}
	eng := NewEngine(kc, gm, mcpClient)

	if eng.AdapterRegistry() == nil {
		t.Fatal("expected non-nil AdapterRegistry")
	}

	ctx := context.Background()

	cases := []struct {
		name      string
		ev        types.DiagnosticEvent
		wantIssue types.IssueType
	}{
		{
			name:      "1. Missing Machine",
			ev:        types.DiagnosticEvent{Reason: "MachineMissing", ExpectedMachines: 3, ReadyMachines: 2, Message: "insufficient capacity"},
			wantIssue: types.IssueMachineMissing,
		},
		{
			name:      "2a. OOMKilled within quota",
			ev:        types.DiagnosticEvent{PodName: "db-0", ExitCode: 137, CurrentMemoryLim: "256Mi", QuotaMemoryLimit: "4Gi", QuotaMemoryUsed: "512Mi"},
			wantIssue: types.IssuePodOOMKilled,
		},
		{
			name:      "2b. OOMKilled exceeding quota",
			ev:        types.DiagnosticEvent{PodName: "singlepod", ExitCode: 137, CurrentMemoryLim: "1Gi", CurrentMemoryReq: "1Gi", QuotaMemoryLimit: "1Gi", QuotaMemoryUsed: "1Gi"},
			wantIssue: types.IssueNamespaceQuotaExceed,
		},
		{
			name:      "3. Explicit Quota Exceeded",
			ev:        types.DiagnosticEvent{Reason: "Exceeded Quota"},
			wantIssue: types.IssueNamespaceQuotaExceed,
		},
		{
			name:      "4. LimitRange Violation",
			ev:        types.DiagnosticEvent{Reason: "LimitRange violation"},
			wantIssue: types.IssueLimitRangeViolation,
		},
		{
			name:      "5. ImagePullBackOff",
			ev:        types.DiagnosticEvent{PodName: "web-0", Reason: "ImagePullBackOff"},
			wantIssue: types.IssueImagePullBackOff,
		},
		{
			name:      "6. Sidecar Container Failure",
			ev:        types.DiagnosticEvent{Reason: "Sidecar startup failed"},
			wantIssue: types.IssueSidecarContainerFailure,
		},
		{
			name:      "7. Liveness Probe Failure",
			ev:        types.DiagnosticEvent{Reason: "Liveness probe unhealthy"},
			wantIssue: types.IssueLivenessProbeFailure,
		},
		{
			name:      "8. Pod Evicted DiskPressure",
			ev:        types.DiagnosticEvent{Reason: "Evicted DiskPressure"},
			wantIssue: types.IssuePodEvictedNodePressure,
		},
		{
			name:      "9. Pod Stuck Terminating",
			ev:        types.DiagnosticEvent{Reason: "Pod stuck terminating finalizer"},
			wantIssue: types.IssuePodStuckTerminating,
		},
		{
			name:      "10. HPA Maxed Out",
			ev:        types.DiagnosticEvent{HPAName: "api-hpa", Reason: "ScalingLimited maxReplicas"},
			wantIssue: types.IssueHPAMaxedOut,
		},
		{
			name:      "11. PDB Blocking Drain",
			ev:        types.DiagnosticEvent{PDBName: "db-pdb", Reason: "disruptionsAllowed=0"},
			wantIssue: types.IssuePDBBlockingDrain,
		},
		{
			name:      "12. DRA Allocation Failure",
			ev:        types.DiagnosticEvent{Reason: "ResourceClaim DRA allocation failed"},
			wantIssue: types.IssueDRAAllocationFailure,
		},
		{
			name:      "13. PVC Provisioning Pending",
			ev:        types.DiagnosticEvent{Reason: "ProvisioningFailed unbound immediate persistentvolumeclaims"},
			wantIssue: types.IssuePVCBindingPending,
		},
		{
			name:      "14. PVC Capacity Exhausted",
			ev:        types.DiagnosticEvent{PVCName: "data-0", CurrentStorage: "0", Reason: "PVCFilesystemFull"},
			wantIssue: types.IssuePVCCapacityExhausted,
		},
		{
			name:      "15. VolumeAttachment Multi-Attach",
			ev:        types.DiagnosticEvent{Reason: "Multi-Attach error for volumeattachment"},
			wantIssue: types.IssueVolumeAttachmentStuck,
		},
		{
			name:      "16. Service Endpoints Empty",
			ev:        types.DiagnosticEvent{ServiceName: "api-svc", Reason: "No endpoints available"},
			wantIssue: types.IssueServiceEndpointsEmpty,
		},
		{
			name:      "17. NetworkPolicy Drop",
			ev:        types.DiagnosticEvent{Reason: "NetworkPolicy OVN drop"},
			wantIssue: types.IssueNetworkPolicyDrop,
		},
		{
			name:      "18. OpenShift Route 503",
			ev:        types.DiagnosticEvent{RouteName: "app-route", Reason: "Route 503"},
			wantIssue: types.IssueOCPRouteDegraded,
		},
		{
			name:      "19. CoreDNS Failure",
			ev:        types.DiagnosticEvent{Reason: "CoreDNS SERVFAIL"},
			wantIssue: types.IssueCoreDNSFailure,
		},
		{
			name:      "20. Node NotReady",
			ev:        types.DiagnosticEvent{NodeName: "worker-1", Reason: "NodeNotReady PLEG"},
			wantIssue: types.IssueNodeNotReady,
		},
		{
			name:      "21. ClusterOperator Degraded",
			ev:        types.DiagnosticEvent{ClusterOperator: "ingress", Reason: "ClusterOperator Degraded"},
			wantIssue: types.IssueClusterOperatorDegrad,
		},
		{
			name:      "22. MachineConfigPool Degraded",
			ev:        types.DiagnosticEvent{MachineConfigPool: "worker", Reason: "MachineConfig drift"},
			wantIssue: types.IssueMCPNodeUpdatePaused,
		},
		{
			name:      "23. Etcd High Latency",
			ev:        types.DiagnosticEvent{Reason: "etcd fsync quorum slow"},
			wantIssue: types.IssueEtcdHighLatency,
		},
		{
			name:      "24. Certificate Expiring",
			ev:        types.DiagnosticEvent{Reason: "x509 CSR certificate expiring"},
			wantIssue: types.IssueCertificateExpiring,
		},
		{
			name:      "25. RBAC Forbidden",
			ev:        types.DiagnosticEvent{Reason: "RBAC forbidden SCC"},
			wantIssue: types.IssueRBACPermissionDenied,
		},
		{
			name:      "26. Default CrashLoopBackOff",
			ev:        types.DiagnosticEvent{PodName: "app-1", Reason: "CrashLoopBackOff"},
			wantIssue: types.IssueCrashLoopBackOff,
		},
		{
			name: "27a. Operator CR Adapter (within quota)",
			ev: types.DiagnosticEvent{
				OwnerAPIVersion:  "postgresql.cnpg.io/v1",
				OwnerKind:        "Cluster",
				OwnerName:        "pg-cluster",
				PodName:          "pg-cluster-1",
				ExitCode:         137,
				Reason:           "OOMKilled",
				CurrentMemoryLim: "256Mi",
			},
			wantIssue: types.IssuePodOOMKilled,
		},
		{
			name: "27b. Operator CR Adapter (exceeding quota)",
			ev: types.DiagnosticEvent{
				OwnerAPIVersion:  "postgresql.cnpg.io/v1",
				OwnerKind:        "Cluster",
				OwnerName:        "pg-cluster",
				ExitCode:         137,
				Reason:           "OOMKilled",
				CurrentMemoryLim: "512Mi",
				QuotaMemoryLimit: "512Mi",
				QuotaMemoryUsed:  "512Mi",
			},
			wantIssue: types.IssueNamespaceQuotaExceed,
		},
		{
			name: "28. Pod Error Status Investigation",
			ev: types.DiagnosticEvent{
				Namespace:     "prod",
				PodName:       "batch-worker-1",
				ContainerName: "worker",
				NodeName:      "kind-control-plane",
				ExitCode:      1,
				Reason:        "Error",
				Message:       "container terminated with exit code 1",
				PodLogs:       "FATAL: connection refused to postgres-ha:5432",
			},
			wantIssue: types.IssuePodError,
		},
		{
			name: "29. CrashLoopBackOff with NodeName populated",
			ev: types.DiagnosticEvent{
				Namespace: "error-demo",
				PodName:   "app-worker-1",
				NodeName:  "kind-control-plane",
				Reason:    "CrashLoopBackOff",
			},
			wantIssue: types.IssueCrashLoopBackOff,
		},
		{
			name: "30. Missing ServiceAccount from ReplicaFailure",
			ev: types.DiagnosticEvent{
				Namespace: "rbac-demo",
				OwnerKind: "Deployment",
				OwnerName: "audit-collector",
				Reason:    "FailedCreate",
				Message:   `pods "audit-collector-7d9f-abc" is forbidden: error looking up service account rbac-demo/audit-writer-sa: serviceaccount "audit-writer-sa" not found`,
			},
			wantIssue: types.IssueRBACPermissionDenied,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assess, err := eng.EvaluateAndAct(ctx, tc.ev)
			if err != nil {
				t.Fatalf("EvaluateAndAct failed: %v", err)
			}
			if assess.IssueType != tc.wantIssue {
				t.Fatalf("expected issueType %s, got %s", tc.wantIssue, assess.IssueType)
			}
		})
	}

	// Test ExecuteApprovedAction across all target kinds
	approvedActions := []types.RemediationAction{
		{
			TargetKind:      "ResourceQuota",
			TargetNamespace: "prod",
			TargetName:      "q1",
			PatchPayload:    `{}`,
		},
		{
			TargetKind:      "StatefulSet",
			TargetNamespace: "prod",
			TargetName:      "sts1",
			PatchPayload:    `{"spec":{"template":{"spec":{"containers":[{"name":"db","resources":{"requests":{"memory":"512Mi"},"limits":{"memory":"1Gi"}}}]}}}}`,
		},
		{
			TargetKind:   "MachineSet",
			TargetName:   "ms1",
			PatchPayload: `{}`,
		},
		{
			TargetAPIVersion: "postgresql.cnpg.io/v1",
			TargetKind:       "Cluster",
			TargetNamespace:  "prod",
			TargetName:       "pg-cluster",
			PatchPayload:     `{"spec":{"resources":{"limits":{"memory":"1Gi"}}}}`,
		},
		{
			TargetAPIVersion: "v1",
			TargetKind:       "PersistentVolumeClaim",
			TargetNamespace:  "storage-demo",
			TargetName:       "misconfigured-pvc",
			Operation:        "RECONCILE_PVC_STORAGECLASS",
			PatchPayload:     `{"spec":{"storageClassName":"standard"}}`,
		},
		{
			TargetAPIVersion: "v1",
			TargetKind:       "PersistentVolumeClaim",
			TargetNamespace:  "prod",
			TargetName:       "stale-pvc",
			Operation:        "MCP_TOOL_RESOURCES_DELETE",
			PatchPayload:     `{"toolName":"resources_delete","arguments":{"apiVersion":"v1","kind":"PersistentVolumeClaim","namespace":"prod","name":"stale-pvc"}}`,
		},
	}
	for _, act := range approvedActions {
		if err := eng.ExecuteApprovedAction(ctx, act); err != nil {
			t.Fatalf("ExecuteApprovedAction(%s) failed: %v", act.TargetKind, err)
		}
	}
	if len(mcpClient.calledTools) != 1 || mcpClient.calledTools[0] != "resources_delete" {
		t.Fatalf("expected approved MCP_TOOL_RESOURCES_DELETE to invoke resources_delete via CallTool, got %v", mcpClient.calledTools)
	}
}

func TestExecuteApprovedActionImmutablePodRecreates(t *testing.T) {
	t.Setenv("KUBE_SIMULATION_MODE", "true")

	kc := k8s.NewClient()
	gm := gitops.NewManager(kc)
	mcpClient := &mockMCPExecutor{failFirstApply: true}
	eng := NewEngine(kc, gm, mcpClient)

	act := types.RemediationAction{
		TargetAPIVersion: "v1",
		TargetKind:       "Pod",
		TargetNamespace:  "error-demo",
		TargetName:       "error-demo-worker",
		Operation:        "MCP_TOOL_RESOURCES_CREATE_OR_UPDATE",
		PatchPayload:     `{"toolName":"resources_create_or_update","arguments":{"resource":"{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"error-demo-worker\",\"namespace\":\"error-demo\",\"uid\":\"abc\",\"resourceVersion\":\"123\"},\"spec\":{\"containers\":[{\"name\":\"worker\",\"command\":[\"sh\",\"-c\",\"echo ok\"]}]},\"status\":{\"phase\":\"Failed\"}}"}}`,
	}

	if err := eng.ExecuteApprovedAction(context.Background(), act); err != nil {
		t.Fatalf("expected immutable pod update to delete and recreate cleanly, got err: %v", err)
	}

	wantTools := []string{"resources_create_or_update", "pods_delete", "resources_create_or_update"}
	if len(mcpClient.calledTools) != len(wantTools) {
		t.Fatalf("expected tool sequence %v, got %v", wantTools, mcpClient.calledTools)
	}
	for i, w := range wantTools {
		if mcpClient.calledTools[i] != w {
			t.Fatalf("step %d: expected tool %q, got %q", i, w, mcpClient.calledTools[i])
		}
	}

	recreateManifest, _ := mcpClient.calledArgs[2]["resource"].(string)
	if strings.Contains(recreateManifest, `"resourceVersion"`) || strings.Contains(recreateManifest, `"uid"`) || strings.Contains(recreateManifest, `"status"`) {
		t.Fatalf("expected server-managed fields stripped from recreated Pod manifest, got: %s", recreateManifest)
	}

	// Test YAML manifest stripping & helper branches
	yamlClean := stripServerMetadataFromManifest("apiVersion: v1\nkind: Pod\nmetadata:\n  name: p1\n  uid: u1\n  resourceVersion: \"5\"\n  creationTimestamp: \"2026-01-01T00:00:00Z\"\nstatus:\n  phase: Failed\nspec:\n  containers: []\n")
	if strings.Contains(yamlClean, "resourceVersion") || strings.Contains(yamlClean, "phase: Failed") || strings.Contains(yamlClean, "uid:") {
		t.Fatalf("expected YAML server metadata stripped, got:\n%s", yamlClean)
	}
	if !isImmutablePodUpdateError(fmt.Errorf("field is immutable")) || isImmutablePodUpdateError(nil) {
		t.Fatal("unexpected isImmutablePodUpdateError result")
	}

	// Test remaining ExecuteApprovedAction branches (CSR, PDB, Pod finalizer, default Create-if-missing) + GitOpsManager()
	if eng.GitOpsManager() == nil {
		t.Fatal("expected non-nil GitOpsManager")
	}
	extraActions := []types.RemediationAction{
		{TargetAPIVersion: "certificates.k8s.io/v1", TargetKind: "CertificateSigningRequest", TargetName: "csr-node-1", Description: "approve csr"},
		{TargetAPIVersion: "policy/v1", TargetKind: "PodDisruptionBudget", TargetNamespace: "prod", TargetName: "strict-pdb", PatchPayload: `{"spec":{"maxUnavailable":1}}`},
		{TargetAPIVersion: "v1", TargetKind: "Pod", TargetNamespace: "prod", TargetName: "stuck-0", Operation: "CLEAR_STALE_FINALIZER_AND_FORCE_DELETE_POD", PatchPayload: `{"metadata":{"finalizers":null}}`},
		{TargetAPIVersion: "rbac.authorization.k8s.io/v1", TargetKind: "RoleBinding", TargetNamespace: "prod", TargetName: "new-rb", PatchPayload: `{}`},
	}
	for _, a := range extraActions {
		if err := eng.ExecuteApprovedAction(context.Background(), a); err != nil {
			t.Fatalf("ExecuteApprovedAction(%s) failed: %v", a.TargetKind, err)
		}
	}

	// Test handlePodErrorInvestigation when PodLogs is empty (fetches via MCP)
	assess, err := eng.EvaluateAndAct(context.Background(), types.DiagnosticEvent{
		Namespace: "error-demo",
		PodName:   "err-pod",
		ExitCode:  1,
		Reason:    "Error",
	})
	if err != nil || assess.IssueType != types.IssuePodError {
		t.Fatalf("expected POD_ERROR from empty PodLogs investigation, got %+v (%v)", assess, err)
	}

	// Test PDB minAvailable conflict clearing against live mock API
	var pdbPatched string
	pdbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{"spec": map[string]any{"minAvailable": 1}})
			return
		}
		if r.Method == http.MethodPatch {
			b, _ := io.ReadAll(r.Body)
			pdbPatched = string(b)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer pdbSrv.Close()
	t.Setenv("KUBE_API_SERVER", pdbSrv.URL)
	t.Setenv("KUBE_BEARER_TOKEN", "tok")
	t.Setenv("KUBE_SIMULATION_MODE", "false")
	liveEng := NewEngine(k8s.NewClient(), gm, mcpClient)
	if err := liveEng.ExecuteApprovedAction(context.Background(), types.RemediationAction{
		TargetAPIVersion: "policy/v1",
		TargetKind:       "PodDisruptionBudget",
		TargetNamespace:  "prod",
		TargetName:       "strict-pdb",
		PatchPayload:     `{"spec":{"maxUnavailable":1}}`,
	}); err != nil {
		t.Fatalf("PDB minAvailable conflict remediation failed: %v", err)
	}
	if !strings.Contains(pdbPatched, `"minAvailable":null`) {
		t.Fatalf("expected minAvailable:null in PDB patch, got: %s", pdbPatched)
	}

	// Test ImagePullBackOff on standard Kubernetes (no ImageDigestMirrorSet CRD) targets workload in ev.Namespace
	imgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "imagedigestmirrorsets.config.openshift.io") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{}})
	}))
	defer imgSrv.Close()
	t.Setenv("KUBE_API_SERVER", imgSrv.URL)
	t.Setenv("KUBE_BEARER_TOKEN", "tok")
	t.Setenv("KUBE_SIMULATION_MODE", "false")
	imgEng := NewEngine(k8s.NewClient(), gm, mcpClient)
	imgAssess, err := imgEng.EvaluateAndAct(context.Background(), types.DiagnosticEvent{
		Namespace: "imagepull-demo",
		PodName:   "checkout-ui-1",
		OwnerKind: "Deployment",
		OwnerName: "checkout-ui",
		Reason:    "ImagePullBackOff",
	})
	if err != nil || len(imgAssess.PlannedActions) == 0 || imgAssess.PlannedActions[0].TargetNamespace != "imagepull-demo" || imgAssess.PlannedActions[0].TargetKind != "Deployment" {
		t.Fatalf("expected ImagePullBackOff on non-OCP to target Deployment in imagepull-demo, got %+v (%v)", imgAssess, err)
	}
}
