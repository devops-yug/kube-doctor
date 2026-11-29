package llm

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/devops-yug/kube-doctor/internal/mcp"
	"github.com/devops-yug/kube-doctor/internal/types"
)

// Risk level constants assigned by kube-doctor's MCP Command Governance Guard.
const (
	RiskReadOnly          = "READ_ONLY"
	RiskLowRiskMutation   = "LOW_RISK_MUTATION"
	RiskHighRiskMutation  = "HIGH_RISK_MUTATION"
	RiskDestructive       = "DESTRUCTIVE"
)

// CommandAssessment is the governance verdict produced by kube-doctor before
// forwarding any LLM-requested command (e.g. from Gemini) to containers/kubernetes-mcp-server.
type CommandAssessment struct {
	ToolName         string            `json:"toolName"`
	Arguments        map[string]any    `json:"arguments,omitempty"`
	RiskLevel        string            `json:"riskLevel"`
	Policy           types.ActionPolicy `json:"policy"`
	Criticality      types.Criticality `json:"criticality"`
	Severity         types.Severity    `json:"severity"`
	TargetAPIVersion string            `json:"targetApiVersion"`
	TargetKind       string            `json:"targetKind"`
	TargetNamespace  string            `json:"targetNamespace"`
	TargetName       string            `json:"targetName"`
	Reason           string            `json:"reason"`
}

// AssessMCPCommand evaluates an MCP tool invocation requested by an LLM (such as Gemini)
// BEFORE kube-doctor executes it against containers/kubernetes-mcp-server.
//
// Read-only diagnostic commands are permitted immediately (AUTO_REMEDIATE).
// Destructive commands (e.g. deleting a PersistentVolumeClaim, Pod, or any resource),
// container exec, scaling, and cluster mutations are intercepted and gated behind
// human approval (APPROVAL_REQUIRED).
func AssessMCPCommand(toolName string, args map[string]any) CommandAssessment {
	if args == nil {
		args = map[string]any{}
	}

	base := CommandAssessment{
		ToolName:         toolName,
		Arguments:        args,
		TargetAPIVersion: stringArg(args, "apiVersion"),
		TargetKind:       stringArg(args, "kind"),
		TargetNamespace:  stringArg(args, "namespace"),
		TargetName:       stringArg(args, "name"),
	}

	switch toolName {
	// --- 1. Strictly Read-Only Diagnostic & Inspection Tools ---
	case mcp.ToolEventsList,
		mcp.ToolNamespacesList,
		mcp.ToolProjectsList,
		mcp.ToolNodesLog,
		mcp.ToolNodesStatsSummary,
		mcp.ToolNodesTop,
		mcp.ToolPodsList,
		mcp.ToolPodsListInNamespace,
		mcp.ToolPodsGet,
		mcp.ToolPodsTop,
		mcp.ToolPodsLog,
		mcp.ToolResourcesList,
		mcp.ToolResourcesGet:
		base.RiskLevel = RiskReadOnly
		base.Policy = types.PolicyAutoRemediate
		base.Criticality = types.CriticalityP3Low
		base.Severity = types.SeveritySev4
		base.Reason = fmt.Sprintf("Read-only diagnostic MCP tool %q is safe to execute automatically.", toolName)
		return base

	// --- 2. Destructive Resource Deletion (e.g. delete PVC, PV, Namespace, StatefulSet, Deployment) ---
	case mcp.ToolResourcesDelete:
		kind := nonEmptyOrDefault(base.TargetKind, "Resource")
		apiVer := nonEmptyOrDefault(base.TargetAPIVersion, "v1")
		target := formatTarget(base.TargetNamespace, base.TargetName)
		base.TargetAPIVersion = apiVer
		base.TargetKind = kind
		base.RiskLevel = RiskDestructive
		base.Policy = types.PolicyApprovalRequired
		base.Criticality = types.CriticalityP0Critical
		base.Severity = types.SeveritySev1
		if isStatefulOrStorageKind(kind) {
			base.Reason = fmt.Sprintf("DESTRUCTIVE STORAGE/STATEFUL ACTION BLOCKED: deleting %s %s can cause irreversible data loss; human approval is required before execution.", kind, target)
		} else {
			base.Reason = fmt.Sprintf("DESTRUCTIVE ACTION BLOCKED: deleting %s %s (%s) requires human approval before execution.", kind, target, apiVer)
		}
		return base

	// --- 3. Pod Deletion ---
	case mcp.ToolPodsDelete:
		base.TargetAPIVersion = "v1"
		base.TargetKind = "Pod"
		target := formatTarget(base.TargetNamespace, base.TargetName)
		base.RiskLevel = RiskDestructive
		base.Policy = types.PolicyApprovalRequired
		if isCriticalNamespace(base.TargetNamespace) {
			base.Criticality = types.CriticalityP0Critical
			base.Severity = types.SeveritySev1
		} else {
			base.Criticality = types.CriticalityP1High
			base.Severity = types.SeveritySev2
		}
		base.Reason = fmt.Sprintf("DESTRUCTIVE ACTION BLOCKED: deleting Pod %s requires human approval before execution.", target)
		return base

	// --- 4. Container Exec (Arbitrary Command Execution inside Pod) ---
	case mcp.ToolPodsExec:
		base.TargetAPIVersion = "v1"
		base.TargetKind = "Pod"
		target := formatTarget(base.TargetNamespace, base.TargetName)
		base.RiskLevel = RiskHighRiskMutation
		base.Policy = types.PolicyApprovalRequired
		base.Criticality = types.CriticalityP0Critical
		base.Severity = types.SeveritySev1
		base.Reason = fmt.Sprintf("HIGH-RISK ACTION BLOCKED: executing arbitrary commands inside Pod %s via pods_exec requires human approval.", target)
		return base

	// --- 5. Resource Scaling (Read-Only when `scale` is omitted; Approval-Required when mutating) ---
	case mcp.ToolResourcesScale:
		scaleVal, hasScale := intArg(args, "scale")
		if !hasScale {
			base.RiskLevel = RiskReadOnly
			base.Policy = types.PolicyAutoRemediate
			base.Criticality = types.CriticalityP3Low
			base.Severity = types.SeveritySev4
			base.Reason = "Read-only scale inspection (no target scale value provided) is safe to execute automatically."
			return base
		}
		kind := nonEmptyOrDefault(base.TargetKind, "Workload")
		base.TargetKind = kind
		base.TargetAPIVersion = nonEmptyOrDefault(base.TargetAPIVersion, "apps/v1")
		target := formatTarget(base.TargetNamespace, base.TargetName)
		base.RiskLevel = RiskHighRiskMutation
		base.Policy = types.PolicyApprovalRequired
		if scaleVal == 0 || isInfrastructureKind(kind) {
			base.Criticality = types.CriticalityP0Critical
			base.Severity = types.SeveritySev1
			base.Reason = fmt.Sprintf("HIGH-RISK SCALE BLOCKED: scaling %s %s to %d replicas modifies critical capacity or causes service outage; human approval is required.", kind, target, scaleVal)
		} else {
			base.Criticality = types.CriticalityP1High
			base.Severity = types.SeveritySev2
			base.Reason = fmt.Sprintf("MUTATING SCALE BLOCKED: scaling %s %s to %d replicas requested by LLM requires human approval before execution.", kind, target, scaleVal)
		}
		return base

	// --- 6. Resource Create or Update (Server-Side Apply) ---
	case mcp.ToolResourcesCreateOrUpdate:
		apiVer, kind, ns, name := extractManifestIdentity(stringArg(args, "resource"))
		if apiVer != "" {
			base.TargetAPIVersion = apiVer
		}
		if kind != "" {
			base.TargetKind = kind
		}
		if ns != "" {
			base.TargetNamespace = ns
		}
		if name != "" {
			base.TargetName = name
		}
		base.TargetAPIVersion = nonEmptyOrDefault(base.TargetAPIVersion, "v1")
		base.TargetKind = nonEmptyOrDefault(base.TargetKind, "Resource")
		target := formatTarget(base.TargetNamespace, base.TargetName)

		base.RiskLevel = RiskHighRiskMutation
		base.Policy = types.PolicyApprovalRequired
		if isHighImpactMutationKind(base.TargetKind) || isCriticalNamespace(base.TargetNamespace) {
			base.Criticality = types.CriticalityP0Critical
			base.Severity = types.SeveritySev1
			base.Reason = fmt.Sprintf("HIGH-IMPACT MUTATION BLOCKED: creating/updating %s %s (%s) requires human approval.", base.TargetKind, target, base.TargetAPIVersion)
		} else {
			base.Criticality = types.CriticalityP1High
			base.Severity = types.SeveritySev2
			base.Reason = fmt.Sprintf("LLM-INITIATED MUTATION BLOCKED: creating/updating %s %s (%s) requires human approval before applying to cluster.", base.TargetKind, target, base.TargetAPIVersion)
		}
		return base

	// --- 7. Fail-Safe Default for Any Unknown Tool ---
	default:
		base.TargetAPIVersion = nonEmptyOrDefault(base.TargetAPIVersion, "v1")
		base.TargetKind = nonEmptyOrDefault(base.TargetKind, "Unknown")
		base.RiskLevel = RiskHighRiskMutation
		base.Policy = types.PolicyApprovalRequired
		base.Criticality = types.CriticalityP1High
		base.Severity = types.SeveritySev2
		base.Reason = fmt.Sprintf("UNRECOGNIZED MCP COMMAND BLOCKED: tool %q is not in the read-only allowlist and requires human approval.", toolName)
		return base
	}
}

func stringArg(args map[string]any, key string) string {
	v, ok := args[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return strings.TrimSpace(fmt.Sprint(v))
}

func intArg(args map[string]any, key string) (int, bool) {
	v, ok := args[key]
	if !ok || v == nil {
		return 0, false
	}
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		return int(n), true
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return int(i), true
		}
	}
	return 0, false
}

func nonEmptyOrDefault(val, fallback string) string {
	if strings.TrimSpace(val) != "" {
		return strings.TrimSpace(val)
	}
	return fallback
}

func formatTarget(namespace, name string) string {
	if namespace != "" && name != "" {
		return namespace + "/" + name
	}
	if name != "" {
		return name
	}
	if namespace != "" {
		return namespace + "/<unnamed>"
	}
	return "<unspecified>"
}

func isStatefulOrStorageKind(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "persistentvolumeclaim", "pvc", "persistentvolume", "pv", "storageclass", "volumeattachment", "statefulset", "namespace":
		return true
	default:
		return false
	}
}

func isInfrastructureKind(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "machineset", "machinedeployment", "machine", "node", "clusteroperator", "machineconfigpool", "etcd":
		return true
	default:
		return false
	}
}

func isHighImpactMutationKind(kind string) bool {
	if isStatefulOrStorageKind(kind) || isInfrastructureKind(kind) {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "resourcequota", "limitrange", "networkpolicy", "adminnetworkpolicy",
		"poddisruptionbudget", "secret", "clusterrole", "clusterrolebinding",
		"role", "rolebinding", "imagedigestmirrorset", "certificatesigningrequest":
		return true
	default:
		return false
	}
}

func isCriticalNamespace(ns string) bool {
	switch strings.ToLower(strings.TrimSpace(ns)) {
	case "kube-system", "kube-public", "kube-node-lease", "openshift-etcd",
		"openshift-kube-apiserver", "openshift-machine-api", "openshift-storage", "kube-doctor-system":
		return true
	default:
		return false
	}
}

// extractManifestIdentity parses basic apiVersion, kind, metadata.name, and metadata.namespace
// from either a JSON or simple YAML Kubernetes manifest string without external YAML dependencies.
func extractManifestIdentity(raw string) (apiVersion, kind, namespace, name string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", "", ""
	}
	if strings.HasPrefix(trimmed, "{") {
		var obj struct {
			APIVersion string `json:"apiVersion"`
			Kind       string `json:"kind"`
			Metadata   struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			} `json:"metadata"`
		}
		if err := json.Unmarshal([]byte(trimmed), &obj); err == nil {
			return obj.APIVersion, obj.Kind, obj.Metadata.Namespace, obj.Metadata.Name
		}
	}

	// Lightweight line-based YAML extraction for top-level apiVersion, kind, and metadata.{name,namespace}
	inMetadata := false
	for _, line := range strings.Split(trimmed, "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		clean := strings.TrimSpace(line)
		if indent == 0 {
			inMetadata = strings.HasPrefix(clean, "metadata:")
			if k, v, ok := splitYAMLKV(clean); ok {
				switch k {
				case "apiVersion":
					apiVersion = v
				case "kind":
					kind = v
				}
			}
			continue
		}
		if inMetadata && indent > 0 {
			if k, v, ok := splitYAMLKV(clean); ok {
				switch k {
				case "name":
					if name == "" {
						name = v
					}
				case "namespace":
					if namespace == "" {
						namespace = v
					}
				}
			}
		}
	}
	return apiVersion, kind, namespace, name
}

func splitYAMLKV(line string) (string, string, bool) {
	idx := strings.Index(line, ":")
	if idx <= 0 {
		return "", "", false
	}
	k := strings.TrimSpace(line[:idx])
	v := strings.TrimSpace(line[idx+1:])
	v = strings.Trim(v, `"'`)
	return k, v, true
}
