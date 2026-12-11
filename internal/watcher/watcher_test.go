package watcher

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/devops-yug/kube-doctor/internal/gitops"
	"github.com/devops-yug/kube-doctor/internal/k8s"
	"github.com/devops-yug/kube-doctor/internal/remediation"
	"github.com/devops-yug/kube-doctor/internal/types"
)

type mockLLMDiagnostician struct{}

func (m *mockLLMDiagnostician) DiagnoseAndRemediateEvent(ctx context.Context, ev types.DiagnosticEvent) (*types.TriageAssessment, string, error) {
	return &types.TriageAssessment{
		EventID:     ev.ID,
		IssueType:   types.IssuePodOOMKilled,
		Criticality: types.CriticalityP1High,
		Severity:    types.SeveritySev2,
		Summary:     "Mock diagnosed " + ev.Reason,
		PlannedActions: []types.RemediationAction{
			{
				TargetAPIVersion: "postgresql.cnpg.io/v1",
				TargetKind:       "Cluster",
				TargetNamespace:  ev.Namespace,
				TargetName:       "pg-cluster",
				Status:           "EXECUTED",
			},
		},
	}, "Mock LLM analysis", nil
}

func TestWatcherScanAlertmanagerAndEffectiveness(t *testing.T) {
	// Mock Kubernetes API server returning an OOMKilled pod, a healthy pod, and a CNPG Cluster CR
	mux := http.NewServeMux()
	mux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"gitVersion": "v1.35.2"})
	})
	mux.HandleFunc("/api/v1/pods", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items": []map[string]any{
				{
					"metadata": map[string]any{"name": "db-0", "namespace": "production"},
					"spec": map[string]any{
						"nodeName": "worker-1",
						"containers": []map[string]any{
							{"name": "db", "resources": map[string]any{"limits": map[string]string{"memory": "256Mi"}}},
						},
					},
					"status": map[string]any{
						"phase": "Running",
						"containerStatuses": []map[string]any{
							{
								"name":         "db",
								"ready":        false,
								"restartCount": 3,
								"state": map[string]any{
									"terminated": map[string]any{"exitCode": 137, "reason": "OOMKilled"},
								},
							},
						},
					},
				},
			},
		})
	})
	mux.HandleFunc("/api/v1/namespaces/production/pods/db-0", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": map[string]any{
				"phase": "Running",
				"containerStatuses": []map[string]any{
					{"name": "db", "ready": true, "restartCount": 0},
				},
			},
		})
	})
	mux.HandleFunc("/apis/postgresql.cnpg.io/v1/namespaces/production/clusters/pg-cluster", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"spec":   map[string]any{"instances": 3},
			"status": map[string]any{"phase": "Cluster in healthy state"},
		})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{}})
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	t.Setenv("KUBE_API_SERVER", srv.URL)
	t.Setenv("KUBE_BEARER_TOKEN", "tok")
	t.Setenv("KUBE_SIMULATION_MODE", "false")
	t.Setenv("WATCH_INTERVAL_SECONDS", "5")
	t.Setenv("KUBE_DOCTOR_CLUSTER_ID", "test-cluster")
	t.Setenv("KUBE_DOCTOR_MODE", "agent")

	kc := k8s.NewClient()
	gm := gitops.NewManager(kc)
	rem := remediation.NewEngine(kc, gm)
	w := NewWatcher(kc, rem, &mockLLMDiagnostician{})

	ctx := context.Background()

	// 1. ScanAndRemediate on live mock cluster
	recs, err := w.ScanAndRemediate(ctx, "CLUSTER_WATCHER", false)
	if err != nil || len(recs) == 0 {
		t.Fatalf("ScanAndRemediate failed: %v, recs=%d", err, len(recs))
	}
	// Second scan within 5m cooldown skips already-seen events unless forced
	recsCooldown, _ := w.ScanAndRemediate(ctx, "CLUSTER_WATCHER", false)
	if len(recsCooldown) != 0 {
		t.Fatalf("expected 0 records during cooldown, got %d", len(recsCooldown))
	}
	// Forced scan re-evaluates
	recsForced, _ := w.ScanAndRemediate(ctx, "CLUSTER_WATCHER", true)
	if len(recsForced) == 0 {
		t.Fatal("expected forced scan to re-evaluate")
	}

	// 2. HandleAlertmanagerWebhook across all alert types (oom, crashloop, quota, nodenotready, pvc full, pvc pending, machine, resolved)
	alerts := AlertmanagerPayload{
		Version: "4",
		Status:  "firing",
		Alerts: []AlertmanagerAlert{
			{Status: "resolved", Labels: map[string]string{"alertname": "ResolvedAlert"}},
			{Status: "firing", Labels: map[string]string{"alertname": "KubePodOOMKilled", "namespace": "production", "pod": "db-0", "statefulset": "db"}},
			{Status: "firing", Labels: map[string]string{"alertname": "KubePodCrashLooping", "namespace": "production", "deployment": "api"}},
			{Status: "firing", Labels: map[string]string{"alertname": "KubeQuotaExceeded", "namespace": "production"}},
			{Status: "firing", Labels: map[string]string{"alertname": "KubeNodeNotReady", "node": "worker-1"}},
			{Status: "firing", Labels: map[string]string{"alertname": "KubePersistentVolumeFillingUp", "persistentvolumeclaim": "data-0"}},
			{Status: "firing", Labels: map[string]string{"alertname": "KubePersistentVolumePending", "persistentvolumeclaim": "data-1"}},
			{Status: "firing", Labels: map[string]string{"alertname": "MachineMissing", "machineset": "ms-1"}},
		},
	}
	wNoLLM := NewWatcher(kc, rem)
	whRecs, err := wNoLLM.HandleAlertmanagerWebhook(ctx, alerts)
	if err != nil || len(whRecs) != 7 {
		t.Fatalf("HandleAlertmanagerWebhook expected 7 records, got %d (%v)", len(whRecs), err)
	}

	// 3. ListIncidents, ListActiveIncidents, ListResolvedIncidents, VerifyRemediationEffectiveness, Status
	_ = wNoLLM.VerifyRemediationEffectiveness(ctx)
	if len(wNoLLM.ListIncidents()) == 0 {
		t.Fatal("expected incidents")
	}
	_ = wNoLLM.ListActiveIncidents()
	_ = wNoLLM.ListResolvedIncidents()
	st := wNoLLM.Status()
	if st["totalIncidents"].(int) == 0 {
		t.Fatalf("unexpected watcher status: %+v", st)
	}

	// Test Start with DISABLE_CLUSTER_WATCHER=true and false
	t.Setenv("DISABLE_CLUSTER_WATCHER", "true")
	wNoLLM.Start(ctx)
	t.Setenv("DISABLE_CLUSTER_WATCHER", "false")
	cCtx, cancel := context.WithCancel(ctx)
	wNoLLM.Start(cCtx)
	cancel()

	// 4. Test Deployment readyReplicas effectiveness check & REJECTED approval propagation
	appReq, _ := gm.CreateApprovalRequest(ctx, types.IssueRBACPermissionDenied, types.CriticalityP1High, types.SeveritySev2, "missing sa", types.RemediationAction{
		ActionID: "act-sa-1", TargetKind: "ServiceAccount", TargetNamespace: "rbac-demo", TargetName: "audit-writer-sa",
	}, nil)
	_, _ = gm.Reject(appReq.ID, "sec-admin")
	assessRej := &types.TriageAssessment{
		PlannedActions: []types.RemediationAction{appReq.Action},
	}
	repDep := wNoLLM.evaluateSingleIncidentEffectiveness(ctx, types.DiagnosticEvent{
		Namespace: "rbac-demo",
		OwnerKind: "Deployment",
		OwnerName: "audit-collector",
	}, assessRej, 1)
	if repDep == nil || assessRej.PlannedActions[0].Status != "REJECTED" {
		t.Fatalf("expected REJECTED status propagated, got %+v", assessRej.PlannedActions[0])
	}

	// 5. Test live Deployment readyReplicas check when PodName is empty
	depMux := http.NewServeMux()
	depMux.HandleFunc("/apis/apps/v1/namespaces/rbac-demo/deployments/audit-collector", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"spec":   map[string]any{"replicas": 1},
			"status": map[string]any{"readyReplicas": 0},
		})
	})
	depSrv := httptest.NewServer(depMux)
	defer depSrv.Close()
	t.Setenv("KUBE_API_SERVER", depSrv.URL)
	t.Setenv("KUBE_BEARER_TOKEN", "tok")
	t.Setenv("KUBE_SIMULATION_MODE", "false")
	wLive := NewWatcher(k8s.NewClient(), rem)
	repNotReady := wLive.evaluateSingleIncidentEffectiveness(ctx, types.DiagnosticEvent{
		Namespace: "rbac-demo",
		OwnerKind: "Deployment",
		OwnerName: "audit-collector",
	}, &types.TriageAssessment{}, 1)
	if repNotReady.VerificationStatus != "PENDING_VERIFICATION" {
		t.Fatalf("expected PENDING_VERIFICATION when Deployment readyReplicas=0/1, got %+v", repNotReady)
	}

	// 6. Test active incident deduplication even after 5m cooldown expires
	dupMux := http.NewServeMux()
	dupMux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"gitVersion": "v1.36.4"})
	})
	dupMux.HandleFunc("/api/v1/pods", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items": []map[string]any{
				{
					"metadata": map[string]any{"name": "checkout-ui-0", "namespace": "imagepull-demo"},
					"spec":     map[string]any{"containers": []map[string]any{{"name": "web"}}},
					"status": map[string]any{
						"phase": "Pending",
						"containerStatuses": []map[string]any{
							{"name": "web", "ready": false, "state": map[string]any{"waiting": map[string]any{"reason": "ImagePullBackOff"}}},
						},
					},
				},
			},
		})
	})
	dupMux.HandleFunc("/api/v1/namespaces/imagepull-demo/pods/checkout-ui-0", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": map[string]any{
				"phase":             "Pending",
				"containerStatuses": []map[string]any{{"name": "web", "ready": false}},
			},
		})
	})
	dupMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{}})
	})
	dupSrv := httptest.NewServer(dupMux)
	defer dupSrv.Close()
	t.Setenv("KUBE_API_SERVER", dupSrv.URL)
	t.Setenv("KUBE_BEARER_TOKEN", "tok")
	t.Setenv("KUBE_SIMULATION_MODE", "false")
	kcDup := k8s.NewClient()
	wDup := NewWatcher(kcDup, remediation.NewEngine(kcDup, gitops.NewManager(kcDup)))
	if recs1, err := wDup.ScanAndRemediate(ctx, "CLUSTER_WATCHER", false); err != nil || len(recs1) != 1 {
		t.Fatalf("expected 1 initial incident, got %d (%v)", len(recs1), err)
	}
	wDup.mu.Lock()
	for k := range wDup.seenEvents {
		wDup.seenEvents[k] = wDup.seenEvents[k].Add(-10 * time.Minute)
	}
	wDup.mu.Unlock()
	if recsDup, err := wDup.ScanAndRemediate(ctx, "CLUSTER_WATCHER", false); err != nil || len(recsDup) != 0 {
		t.Fatalf("expected 0 duplicate incidents while active incident exists, got %d (%v)", len(recsDup), err)
	}

	// 7. Test external resolution (pod deleted -> incident resolves and pending approval clears)
	podGoneMux := http.NewServeMux()
	podGoneMux.HandleFunc("/api/v1/namespaces/imagepull-demo/pods/checkout-ui-0", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	podGoneSrv := httptest.NewServer(podGoneMux)
	defer podGoneSrv.Close()
	t.Setenv("KUBE_API_SERVER", podGoneSrv.URL)
	kcGone := k8s.NewClient()
	gmGone := gitops.NewManager(kcGone)
	wGone := NewWatcher(kcGone, remediation.NewEngine(kcGone, gmGone))
	apprGone, _ := gmGone.CreateApprovalRequest(ctx, types.IssueImagePullBackOff, types.CriticalityP1High, types.SeveritySev2, "img", types.RemediationAction{
		ActionID: "act-img-1", TargetKind: "Deployment", TargetNamespace: "imagepull-demo", TargetName: "checkout-ui",
	}, nil)
	repExt := wGone.evaluateSingleIncidentEffectiveness(ctx, types.DiagnosticEvent{
		Namespace: "imagepull-demo",
		PodName:   "checkout-ui-0",
	}, &types.TriageAssessment{
		PlannedActions: []types.RemediationAction{apprGone.Action},
	}, 1)
	if repExt.VerificationStatus != "VERIFIED_HEALTHY" || len(gmGone.ListPendingApprovals()) != 0 {
		t.Fatalf("expected VERIFIED_HEALTHY and 0 pending approvals after pod deleted, got status=%s pending=%d", repExt.VerificationStatus, len(gmGone.ListPendingApprovals()))
	}

	// Also cover checkExternalResolution when pod becomes Running+Ready and when Deployment is removed
	extMux := http.NewServeMux()
	extMux.HandleFunc("/api/v1/namespaces/imagepull-demo/pods/checkout-ui-ready", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": map[string]any{
				"phase":             "Running",
				"containerStatuses": []map[string]any{{"ready": true}},
			},
		})
	})
	extMux.HandleFunc("/apis/apps/v1/namespaces/imagepull-demo/deployments/checkout-ui", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	extSrv := httptest.NewServer(extMux)
	defer extSrv.Close()
	t.Setenv("KUBE_API_SERVER", extSrv.URL)
	wExt := NewWatcher(k8s.NewClient(), remediation.NewEngine(k8s.NewClient(), gmGone))
	if _, ok := wExt.checkExternalResolution(ctx, types.DiagnosticEvent{Namespace: "imagepull-demo", PodName: "checkout-ui-ready"}); !ok {
		t.Fatal("expected Running+Ready pod to count as externally resolved")
	}
	if _, ok := wExt.checkExternalResolution(ctx, types.DiagnosticEvent{Namespace: "imagepull-demo", OwnerKind: "Deployment", OwnerName: "checkout-ui"}); !ok {
		t.Fatal("expected 404 Deployment to count as externally resolved")
	}
}
