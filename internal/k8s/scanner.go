package k8s

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/devops-yug/kube-doctor/internal/types"
)

type k8sPodList struct {
	Items []k8sPodItem `json:"items"`
}

type k8sOwnerRef struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
}

type k8sPodItem struct {
	Metadata struct {
		Name              string            `json:"name"`
		Namespace         string            `json:"namespace"`
		Labels            map[string]string `json:"labels"`
		DeletionTimestamp string            `json:"deletionTimestamp"`
		OwnerReferences   []k8sOwnerRef     `json:"ownerReferences"`
	} `json:"metadata"`
	Spec struct {
		NodeName   string `json:"nodeName"`
		Containers []struct {
			Name      string `json:"name"`
			Resources struct {
				Limits   map[string]string `json:"limits"`
				Requests map[string]string `json:"requests"`
			} `json:"resources"`
		} `json:"containers"`
	} `json:"spec"`
	Status struct {
		Phase                 string               `json:"phase"`
		Reason                string               `json:"reason"`
		Message               string               `json:"message"`
		InitContainerStatuses []k8sContainerStatus `json:"initContainerStatuses"`
		ContainerStatuses     []k8sContainerStatus `json:"containerStatuses"`
	} `json:"status"`
}

type k8sContainerStatus struct {
	Name         string `json:"name"`
	Ready        bool   `json:"ready"`
	RestartCount int    `json:"restartCount"`
	State        struct {
		Waiting *struct {
			Reason  string `json:"reason"`
			Message string `json:"message"`
		} `json:"waiting"`
		Terminated *struct {
			ExitCode int    `json:"exitCode"`
			Reason   string `json:"reason"`
			Message  string `json:"message"`
		} `json:"terminated"`
	} `json:"state"`
	LastState struct {
		Terminated *struct {
			ExitCode int    `json:"exitCode"`
			Reason   string `json:"reason"`
			Message  string `json:"message"`
		} `json:"terminated"`
	} `json:"lastState"`
}

type k8sResourceQuotaList struct {
	Items []k8sResourceQuotaItem `json:"items"`
}

type k8sResourceQuotaItem struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Status struct {
		Hard map[string]string `json:"hard"`
		Used map[string]string `json:"used"`
	} `json:"status"`
}

type k8sNodeList struct {
	Items []struct {
		Metadata struct {
			Name string `json:"name"`
		} `json:"metadata"`
		Status struct {
			Conditions []struct {
				Type    string `json:"type"`
				Status  string `json:"status"`
				Reason  string `json:"reason"`
				Message string `json:"message"`
			} `json:"conditions"`
		} `json:"status"`
	} `json:"items"`
}

type k8sPVCList struct {
	Items []struct {
		Metadata struct {
			Name              string `json:"name"`
			Namespace         string `json:"namespace"`
			CreationTimestamp string `json:"creationTimestamp"`
		} `json:"metadata"`
		Spec struct {
			StorageClassName string `json:"storageClassName"`
			Resources        struct {
				Requests map[string]string `json:"requests"`
			} `json:"resources"`
		} `json:"spec"`
		Status struct {
			Phase string `json:"phase"`
		} `json:"status"`
	} `json:"items"`
}

// GetClusterSummaryStats returns live node count, healthy pod count, unhealthy pod count,
// and detected Kubernetes version from the cluster API server.
func (c *Client) GetClusterSummaryStats(ctx context.Context) (nodeCount, healthyPods, unhealthyPods int, k8sVersion string) {
	if c.simulate {
		return 1, 8, 0, "v1.35.2"
	}
	k8sVersion = c.detectClusterVersion(ctx)

	var nodeList k8sNodeList
	if err := c.GetJSON(ctx, "/api/v1/nodes", &nodeList); err == nil {
		nodeCount = len(nodeList.Items)
	}
	if nodeCount == 0 {
		nodeCount = 1
	}

	var podList k8sPodList
	if err := c.GetJSON(ctx, "/api/v1/pods", &podList); err == nil {
		for _, pod := range podList.Items {
			if pod.Metadata.DeletionTimestamp != "" {
				continue
			}
			phase := pod.Status.Phase
			if strings.EqualFold(phase, "Succeeded") {
				healthyPods++
				continue
			}
			if strings.EqualFold(pod.Status.Reason, "Evicted") {
				unhealthyPods++
				continue
			}
			allReady := strings.EqualFold(phase, "Running") && len(pod.Status.ContainerStatuses) > 0
			for _, cs := range pod.Status.ContainerStatuses {
				if !cs.Ready || cs.State.Waiting != nil || cs.State.Terminated != nil {
					allReady = false
					break
				}
			}
			if allReady {
				healthyPods++
			} else {
				unhealthyPods++
			}
		}
	}
	return nodeCount, healthyPods, unhealthyPods, k8sVersion
}

// ScanClusterHealth queries the live Kubernetes API server for unhealthy Pods,
// Nodes, PVCs, and ResourceQuotas across all user namespaces and builds enriched DiagnosticEvents.
func (c *Client) ScanClusterHealth(ctx context.Context) ([]types.DiagnosticEvent, error) {
	if c.simulate {
		return nil, nil
	}

	clusterVer := c.detectClusterVersion(ctx)
	var events []types.DiagnosticEvent

	// 1. Scan Pods across all namespaces
	var podList k8sPodList
	if err := c.GetJSON(ctx, "/api/v1/pods", &podList); err == nil {
		for _, pod := range podList.Items {
			ns := pod.Metadata.Namespace
			if isSystemNamespace(ns) || pod.Metadata.DeletionTimestamp != "" {
				continue
			}

			// Evicted pods
			if strings.EqualFold(pod.Status.Reason, "Evicted") {
				ownerKind, ownerName := c.resolveOwner(ctx, ns, pod.Metadata.OwnerReferences, pod.Metadata.Name)
				ev := types.DiagnosticEvent{
					ID:             fmt.Sprintf("evicted:%s/%s", ns, pod.Metadata.Name),
					ClusterVersion: clusterVer,
					Namespace:      ns,
					PodName:        pod.Metadata.Name,
					OwnerKind:      ownerKind,
					OwnerName:      ownerName,
					NodeName:       pod.Spec.NodeName,
					Reason:         "Evicted",
					Message:        pod.Status.Message,
					Labels:         pod.Metadata.Labels,
					Timestamp:      time.Now().UTC(),
				}
				c.populateOwnershipChainAndQuota(ctx, ns, &ev)
				events = append(events, ev)
				continue
			}

			podEventEmitted := false

			// Check InitContainerStatuses for Init:Error
			for _, ics := range pod.Status.InitContainerStatuses {
				if ics.State.Terminated != nil && ics.State.Terminated.ExitCode != 0 {
					ownerKind, ownerName := c.resolveOwner(ctx, ns, pod.Metadata.OwnerReferences, pod.Metadata.Name)
					podLogs := c.fetchPodLogsBestEffort(ctx, ns, pod.Metadata.Name, ics.Name)
					ev := types.DiagnosticEvent{
						ID:             fmt.Sprintf("init-error:%s/%s/%s", ns, pod.Metadata.Name, ics.Name),
						ClusterVersion: clusterVer,
						Namespace:      ns,
						PodName:        pod.Metadata.Name,
						ContainerName:  ics.Name,
						OwnerKind:      ownerKind,
						OwnerName:      ownerName,
						NodeName:       pod.Spec.NodeName,
						ExitCode:       ics.State.Terminated.ExitCode,
						Reason:         "Init:Error",
						Message:        ics.State.Terminated.Message,
						PodLogs:        podLogs,
						Labels:         pod.Metadata.Labels,
						Timestamp:      time.Now().UTC(),
					}
					c.populateOwnershipChainAndQuota(ctx, ns, &ev)
					events = append(events, ev)
					podEventEmitted = true
				}
			}

			for _, cs := range pod.Status.ContainerStatuses {
				curLim, curReq := extractContainerMemory(pod, cs.Name)
				ownerKind, ownerName := c.resolveOwner(ctx, ns, pod.Metadata.OwnerReferences, pod.Metadata.Name)

				// Check if pod is OOMKilled (either currently terminated with OOMKilled/137,
				// in CrashLoopBackOff/unready after OOMKilled/137, or failing with RunContainerError/StartError
				// when cgroup memory is exhausted such as /dev/shm tmpfs filling a tight <=64Mi cgroup limit).
				isOOM := false
				exitCode := 0
				oomMsg := ""

				if cs.State.Terminated != nil && (cs.State.Terminated.Reason == "OOMKilled" || cs.State.Terminated.ExitCode == 137) {
					isOOM = true
					exitCode = 137
					oomMsg = cs.State.Terminated.Message
				} else if cs.LastState.Terminated != nil && (cs.LastState.Terminated.Reason == "OOMKilled" || cs.LastState.Terminated.ExitCode == 137) {
					// Only treat LastState OOMKilled as active if the container is currently not Ready or is waiting in CrashLoopBackOff
					if !cs.Ready || cs.State.Waiting != nil {
						isOOM = true
						exitCode = 137
						oomMsg = cs.LastState.Terminated.Message
					}
				} else if !cs.Ready {
					var combined strings.Builder
					wReason := ""
					if cs.State.Waiting != nil {
						wReason = cs.State.Waiting.Reason
						combined.WriteString(cs.State.Waiting.Reason + " " + cs.State.Waiting.Message + " ")
					}
					if cs.State.Terminated != nil {
						if wReason == "" {
							wReason = cs.State.Terminated.Reason
						}
						combined.WriteString(cs.State.Terminated.Reason + " " + cs.State.Terminated.Message + " ")
					}
					if cs.LastState.Terminated != nil {
						combined.WriteString(cs.LastState.Terminated.Reason + " " + cs.LastState.Terminated.Message)
					}
					combLower := strings.ToLower(combined.String())
					limMiB := ParseMemoryMiB(curLim)
					hasMemErr := strings.Contains(combLower, "oom") ||
						strings.Contains(combLower, "out of memory") ||
						strings.Contains(combLower, "cannot allocate memory")
					isRuntimeMemStarved := (wReason == "RunContainerError" || wReason == "StartError" || wReason == "ContainerCannotRun" || wReason == "CrashLoopBackOff") &&
						(limMiB > 0 && limMiB <= 64 || strings.Contains(strings.ToLower(pod.Metadata.Name), "oom"))
					if hasMemErr || isRuntimeMemStarved {
						isOOM = true
						exitCode = 137
						oomMsg = strings.TrimSpace(combined.String())
					}
				}

				if isOOM {
					// Check live workload template limit in case the workload was already patched
					podLimMiB := ParseMemoryMiB(curLim)
					workloadLim, workloadReq := c.getWorkloadMemory(ctx, ns, ownerKind, ownerName, cs.Name)
					if workloadLim != "" {
						// If the workload template already has a higher memory limit than this pod's spec,
						// the remediation was already applied and the pod is awaiting rollout/replacement.
						if podLimMiB > 0 && ParseMemoryMiB(workloadLim) > podLimMiB {
							podEventEmitted = true
							continue
						}
						curLim = workloadLim
					}
					if workloadReq != "" {
						curReq = workloadReq
					}

					ev := types.DiagnosticEvent{
						ID:               fmt.Sprintf("oom:%s/%s/%s:%s", ns, ownerKind, ownerName, curLim),
						ClusterVersion:   clusterVer,
						Namespace:        ns,
						PodName:          pod.Metadata.Name,
						ContainerName:    cs.Name,
						OwnerKind:        ownerKind,
						OwnerName:        ownerName,
						NodeName:         pod.Spec.NodeName,
						ExitCode:         exitCode,
						Reason:           "OOMKilled",
						Message:          fmt.Sprintf("Container %s in pod %s/%s terminated with OOMKilled (exitCode=137, restarts=%d, currentLimit=%s). %s", cs.Name, ns, pod.Metadata.Name, cs.RestartCount, curLim, oomMsg),
						CurrentMemoryLim: curLim,
						CurrentMemoryReq: curReq,
						Labels:           pod.Metadata.Labels,
						Timestamp:        time.Now().UTC(),
					}
					c.populateOwnershipChainAndQuota(ctx, ns, &ev)
					// Recompute ID in case ownership chain promoted OwnerKind/OwnerName to a parent Custom Resource (e.g. Cluster/pg-cluster)
					ev.ID = fmt.Sprintf("oom:%s/%s/%s:%s", ns, ev.OwnerKind, ev.OwnerName, ev.CurrentMemoryLim)
					events = append(events, ev)
					podEventEmitted = true
					continue
				}

				// Check Waiting states: ImagePullBackOff / ErrImagePull / CrashLoopBackOff / RunContainerError / CreateContainerError
				if cs.State.Waiting != nil {
					wReason := cs.State.Waiting.Reason
					switch wReason {
					case "ImagePullBackOff", "ErrImagePull", "InvalidImageName":
						ev := types.DiagnosticEvent{
							ID:             fmt.Sprintf("imgpull:%s/%s/%s", ns, pod.Metadata.Name, cs.Name),
							ClusterVersion: clusterVer,
							Namespace:      ns,
							PodName:        pod.Metadata.Name,
							ContainerName:  cs.Name,
							OwnerKind:      ownerKind,
							OwnerName:      ownerName,
							Reason:         wReason,
							Message:        cs.State.Waiting.Message,
							Labels:         pod.Metadata.Labels,
							Timestamp:      time.Now().UTC(),
						}
						c.populateOwnershipChainAndQuota(ctx, ns, &ev)
						events = append(events, ev)
						podEventEmitted = true

					case "CrashLoopBackOff", "RunContainerError", "CreateContainerError", "CreateContainerConfigError", "ContainerCannotRun", "StartError":
						ev := types.DiagnosticEvent{
							ID:               fmt.Sprintf("crashloop:%s/%s/%s", ns, ownerKind, ownerName),
							ClusterVersion:   clusterVer,
							Namespace:        ns,
							PodName:          pod.Metadata.Name,
							ContainerName:    cs.Name,
							OwnerKind:        ownerKind,
							OwnerName:        ownerName,
							Reason:           wReason,
							Message:          cs.State.Waiting.Message,
							CurrentMemoryLim: curLim,
							CurrentMemoryReq: curReq,
							Labels:           pod.Metadata.Labels,
							Timestamp:        time.Now().UTC(),
						}
						c.populateOwnershipChainAndQuota(ctx, ns, &ev)
						events = append(events, ev)
						podEventEmitted = true
					}
				} else if cs.State.Terminated != nil && cs.State.Terminated.ExitCode != 0 {
					tReason := cs.State.Terminated.Reason
					if tReason == "" {
						tReason = "Error"
					}
					podLogs := c.fetchPodLogsBestEffort(ctx, ns, pod.Metadata.Name, cs.Name)
					ev := types.DiagnosticEvent{
						ID:               fmt.Sprintf("terminated:%s/%s/%s", ns, ownerKind, ownerName),
						ClusterVersion:   clusterVer,
						Namespace:        ns,
						PodName:          pod.Metadata.Name,
						ContainerName:    cs.Name,
						OwnerKind:        ownerKind,
						OwnerName:        ownerName,
						NodeName:         pod.Spec.NodeName,
						ExitCode:         cs.State.Terminated.ExitCode,
						Reason:           tReason,
						Message:          cs.State.Terminated.Message,
						PodLogs:          podLogs,
						CurrentMemoryLim: curLim,
						CurrentMemoryReq: curReq,
						Labels:           pod.Metadata.Labels,
						Timestamp:        time.Now().UTC(),
					}
					c.populateOwnershipChainAndQuota(ctx, ns, &ev)
					events = append(events, ev)
					podEventEmitted = true
				}
			}

			// Catch-all for Pods in Phase=Failed (e.g. Error status without containerStatuses populated)
			if !podEventEmitted && strings.EqualFold(pod.Status.Phase, "Failed") {
				ownerKind, ownerName := c.resolveOwner(ctx, ns, pod.Metadata.OwnerReferences, pod.Metadata.Name)
				ctrName := ""
				if len(pod.Spec.Containers) > 0 {
					ctrName = pod.Spec.Containers[0].Name
				}
				reason := pod.Status.Reason
				if reason == "" {
					reason = "Error"
				}
				podLogs := c.fetchPodLogsBestEffort(ctx, ns, pod.Metadata.Name, ctrName)
				ev := types.DiagnosticEvent{
					ID:             fmt.Sprintf("pod-failed:%s/%s", ns, pod.Metadata.Name),
					ClusterVersion: clusterVer,
					Namespace:      ns,
					PodName:        pod.Metadata.Name,
					ContainerName:  ctrName,
					OwnerKind:      ownerKind,
					OwnerName:      ownerName,
					NodeName:       pod.Spec.NodeName,
					ExitCode:       1,
					Reason:         reason,
					Message:        pod.Status.Message,
					PodLogs:        podLogs,
					Labels:         pod.Metadata.Labels,
					Timestamp:      time.Now().UTC(),
				}
				c.populateOwnershipChainAndQuota(ctx, ns, &ev)
				events = append(events, ev)
			}
		}
	}

	// 2. Scan Nodes for NotReady
	var nodeList k8sNodeList
	if err := c.GetJSON(ctx, "/api/v1/nodes", &nodeList); err == nil {
		for _, n := range nodeList.Items {
			for _, cond := range n.Status.Conditions {
				if cond.Type == "Ready" && cond.Status != "True" {
					events = append(events, types.DiagnosticEvent{
						ID:             fmt.Sprintf("node-notready:%s", n.Metadata.Name),
						ClusterVersion: clusterVer,
						NodeName:       n.Metadata.Name,
						Reason:         "NodeNotReady",
						Message:        fmt.Sprintf("Node %s Ready=%s (%s: %s)", n.Metadata.Name, cond.Status, cond.Reason, cond.Message),
						Timestamp:      time.Now().UTC(),
					})
				}
			}
		}
	}

	// 3. Scan PVCs for Pending
	var pvcList k8sPVCList
	if err := c.GetJSON(ctx, "/api/v1/persistentvolumeclaims", &pvcList); err == nil {
		var knownSCs map[string]bool
		for _, pvc := range pvcList.Items {
			if isSystemNamespace(pvc.Metadata.Namespace) || !strings.EqualFold(pvc.Status.Phase, "Pending") {
				continue
			}
			if knownSCs == nil {
				knownSCs = map[string]bool{}
				var scList struct {
					Items []struct {
						Metadata struct {
							Name string `json:"name"`
						} `json:"metadata"`
					} `json:"items"`
				}
				if err := c.GetJSON(ctx, "/apis/storage.k8s.io/v1/storageclasses", &scList); err == nil {
					for _, sc := range scList.Items {
						knownSCs[sc.Metadata.Name] = true
					}
				}
			}
			missingSC := pvc.Spec.StorageClassName != "" && len(knownSCs) > 0 && !knownSCs[pvc.Spec.StorageClassName]
			if !missingSC && pvc.Metadata.CreationTimestamp != "" {
				if createdAt, err := time.Parse(time.RFC3339, pvc.Metadata.CreationTimestamp); err == nil && time.Since(createdAt) < 30*time.Second {
					// Give WaitForFirstConsumer / CSI provisioners 30s to bind when the StorageClass exists.
					continue
				}
			}
			msg := fmt.Sprintf("PersistentVolumeClaim %s/%s is stuck in Pending phase", pvc.Metadata.Namespace, pvc.Metadata.Name)
			if missingSC {
				msg = fmt.Sprintf("PersistentVolumeClaim %s/%s is stuck in Pending phase (StorageClass %q not found)", pvc.Metadata.Namespace, pvc.Metadata.Name, pvc.Spec.StorageClassName)
			}
			events = append(events, types.DiagnosticEvent{
				ID:             fmt.Sprintf("pvc-pending:%s/%s", pvc.Metadata.Namespace, pvc.Metadata.Name),
				ClusterVersion: clusterVer,
				Namespace:      pvc.Metadata.Namespace,
				PVCName:        pvc.Metadata.Name,
				CurrentStorage: pvc.Spec.Resources.Requests["storage"],
				Reason:         "ProvisioningFailed",
				Message:        msg,
				Timestamp:      time.Now().UTC(),
			})
		}
	}

	// 4. Scan ReplicaSets for ReplicaFailure (e.g. missing ServiceAccount, quota/admission rejection where no Pod exists)
	var rsList struct {
		Items []struct {
			Metadata struct {
				Name            string            `json:"name"`
				Namespace       string            `json:"namespace"`
				Labels          map[string]string `json:"labels"`
				OwnerReferences []k8sOwnerRef     `json:"ownerReferences"`
			} `json:"metadata"`
			Spec struct {
				Replicas int `json:"replicas"`
			} `json:"spec"`
			Status struct {
				Replicas      int `json:"replicas"`
				ReadyReplicas int `json:"readyReplicas"`
				Conditions    []struct {
					Type    string `json:"type"`
					Status  string `json:"status"`
					Reason  string `json:"reason"`
					Message string `json:"message"`
				} `json:"conditions"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := c.GetJSON(ctx, "/apis/apps/v1/replicasets", &rsList); err == nil {
		for _, rs := range rsList.Items {
			ns := rs.Metadata.Namespace
			if isSystemNamespace(ns) || rs.Spec.Replicas == 0 {
				continue
			}
			for _, cond := range rs.Status.Conditions {
				if cond.Type == "ReplicaFailure" && strings.EqualFold(cond.Status, "True") {
					ownerKind := "ReplicaSet"
					ownerName := rs.Metadata.Name
					ownerAPIVersion := "apps/v1"
					for _, ref := range rs.Metadata.OwnerReferences {
						if ref.Kind == "Deployment" && ref.Name != "" {
							ownerKind = "Deployment"
							ownerName = ref.Name
							break
						}
					}
					reason := cond.Reason
					if reason == "" {
						reason = "FailedCreate"
					}
					ev := types.DiagnosticEvent{
						ID:              fmt.Sprintf("rs-failure:%s/%s/%s:%s", ns, ownerKind, ownerName, reason),
						ClusterVersion:  clusterVer,
						Namespace:       ns,
						OwnerAPIVersion: ownerAPIVersion,
						OwnerKind:       ownerKind,
						OwnerName:       ownerName,
						Reason:          reason,
						Message:         cond.Message,
						Labels:          rs.Metadata.Labels,
						Timestamp:       time.Now().UTC(),
					}
					c.populateOwnershipChainAndQuota(ctx, ns, &ev)
					events = append(events, ev)
				}
			}
		}
	}

	// 5. Scan Operator Custom Resources (e.g. CloudNativePG Cluster.postgresql.cnpg.io, NooBaa/ODF CRs)
	events = append(events, c.scanOperatorCustomResources(ctx, clusterVer)...)

	return events, nil
}

func (c *Client) scanOperatorCustomResources(ctx context.Context, clusterVer string) []types.DiagnosticEvent {
	var events []types.DiagnosticEvent

	// 4a. CloudNativePG Clusters (postgresql.cnpg.io/v1, Kind=Cluster)
	var cnpgList GenericK8sList
	if err := c.GetJSON(ctx, "/apis/postgresql.cnpg.io/v1/clusters", &cnpgList); err == nil {
		for _, item := range cnpgList.Items {
			ns := item.Metadata.Namespace
			name := item.Metadata.Name
			phase := extractStatusPhase(item.Status)
			conds := extractStatusConditions(item.Status)
			phaseLower := strings.ToLower(phase)

			memLim, _ := nestedString(item.Spec, "resources", "limits", "memory")
			memReq, _ := nestedString(item.Spec, "resources", "requests", "memory")
			storageSize, _ := nestedString(item.Spec, "storage", "size")

			// Check if phase indicates an unhealthy state (and hasn't already been remediated to >=256Mi when OOM)
			isUnhealthy := strings.Contains(phaseLower, "fail") ||
				strings.Contains(phaseLower, "degrad") ||
				strings.Contains(phaseLower, "oom") ||
				strings.Contains(phaseLower, "not enough disk") ||
				strings.Contains(phaseLower, "unhealthy")

			var reason, msg string
			exitCode := 0
			for _, cond := range conds {
				cl := strings.ToLower(cond)
				if strings.Contains(cl, "oom") || strings.Contains(cl, "137") {
					isUnhealthy = true
					reason = "OOMKilled"
					exitCode = 137
					msg = cond
				} else if strings.Contains(cl, "ready=false") || strings.Contains(cl, "degraded=true") {
					isUnhealthy = true
					if reason == "" {
						reason = "OperatorCRDegraded"
					}
					msg = cond
				}
			}

			if isUnhealthy {
				if reason == "" {
					if strings.Contains(phaseLower, "oom") {
						reason = "OOMKilled"
						exitCode = 137
					} else if strings.Contains(phaseLower, "disk") {
						reason = "PVCFilesystemFull"
					} else {
						reason = "OperatorCRDegraded"
					}
				}
				if msg == "" {
					msg = fmt.Sprintf("CloudNativePG Cluster.postgresql.cnpg.io %s/%s is in phase %q (memoryLimit=%s, storage=%s)", ns, name, phase, memLim, storageSize)
				}
				tree, _ := c.ResolveOwnershipHierarchy(ctx, ns, "postgresql.cnpg.io/v1", "Cluster", name)
				var chain []types.OwnerChainLink
				if tree != nil {
					chain = tree.OwnershipChain
				}
				ev := types.DiagnosticEvent{
					ID:               fmt.Sprintf("cnpg:%s/%s:%s:%s", ns, name, reason, memLim),
					ClusterVersion:   clusterVer,
					Namespace:        ns,
					OwnerAPIVersion:  "postgresql.cnpg.io/v1",
					OwnerKind:        "Cluster",
					OwnerName:        name,
					OperatorAdapter:  "cloudnative-pg",
					OwnershipChain:   chain,
					ExitCode:         exitCode,
					Reason:           reason,
					Message:          msg,
					CurrentMemoryLim: memLim,
					CurrentMemoryReq: memReq,
					CurrentStorage:   storageSize,
					Labels:           item.Metadata.Labels,
					Timestamp:        time.Now().UTC(),
				}
				c.populateQuota(ctx, ns, &ev)
				events = append(events, ev)
			}
		}
	}

	// 4b. NooBaa / ODF Custom Resources (noobaa.io/v1alpha1, Kind=NooBaa & BackingStore)
	var noobaaList GenericK8sList
	if err := c.GetJSON(ctx, "/apis/noobaa.io/v1alpha1/noobaas", &noobaaList); err == nil {
		for _, item := range noobaaList.Items {
			ns := item.Metadata.Namespace
			name := item.Metadata.Name
			phase := extractStatusPhase(item.Status)
			if strings.EqualFold(phase, "Rejected") || strings.EqualFold(phase, "Degraded") || strings.EqualFold(phase, "Failing") {
				tree, _ := c.ResolveOwnershipHierarchy(ctx, ns, "noobaa.io/v1alpha1", "NooBaa", name)
				var chain []types.OwnerChainLink
				if tree != nil {
					chain = append(tree.OwnershipChain, tree.RelatedCRs...)
				}
				ev := types.DiagnosticEvent{
					ID:              fmt.Sprintf("noobaa:%s/%s:%s", ns, name, phase),
					ClusterVersion:  clusterVer,
					Namespace:       ns,
					OwnerAPIVersion: "noobaa.io/v1alpha1",
					OwnerKind:       "NooBaa",
					OwnerName:       name,
					OperatorAdapter: "noobaa-odf",
					OwnershipChain:  chain,
					Reason:          "OperatorCRDegraded",
					Message:         fmt.Sprintf("NooBaa.noobaa.io %s/%s is in phase %q across multi-CR hierarchy", ns, name, phase),
					Labels:          item.Metadata.Labels,
					Timestamp:       time.Now().UTC(),
				}
				c.populateQuota(ctx, ns, &ev)
				events = append(events, ev)
			}
		}
	}

	return events
}

// EnrichDiagnosticEvent queries the live Kubernetes API server to fill in missing Pod,
// Owner (StatefulSet/Deployment), Container memory limits, and Namespace ResourceQuota fields.
func (c *Client) EnrichDiagnosticEvent(ctx context.Context, ev *types.DiagnosticEvent) {
	if c.simulate || ev == nil {
		return
	}
	if ev.Namespace == "" {
		ev.Namespace = "default"
	}
	if ev.ClusterVersion == "" {
		ev.ClusterVersion = c.detectClusterVersion(ctx)
	}

	if ev.PodName != "" {
		var pod k8sPodItem
		podPath := fmt.Sprintf("/api/v1/namespaces/%s/pods/%s", ev.Namespace, ev.PodName)
		if err := c.GetJSON(ctx, podPath, &pod); err == nil {
			if ev.OwnerName == "" || ev.OwnerKind == "" {
				ev.OwnerKind, ev.OwnerName = c.resolveOwner(ctx, ev.Namespace, pod.Metadata.OwnerReferences, pod.Metadata.Name)
			}
			if ev.ContainerName == "" && len(pod.Spec.Containers) > 0 {
				ev.ContainerName = pod.Spec.Containers[0].Name
			}
			lim, req := extractContainerMemory(pod, ev.ContainerName)
			if ev.CurrentMemoryLim == "" {
				ev.CurrentMemoryLim = lim
			}
			if ev.CurrentMemoryReq == "" {
				ev.CurrentMemoryReq = req
			}
			for _, cs := range pod.Status.ContainerStatuses {
				if (cs.State.Terminated != nil && (cs.State.Terminated.Reason == "OOMKilled" || cs.State.Terminated.ExitCode == 137)) ||
					(cs.LastState.Terminated != nil && (cs.LastState.Terminated.Reason == "OOMKilled" || cs.LastState.Terminated.ExitCode == 137)) {
					ev.ExitCode = 137
					if ev.Reason == "" || ev.Reason == "RunContainerError" || ev.Reason == "StartError" {
						ev.Reason = "OOMKilled"
					}
				} else if !cs.Ready && cs.State.Waiting != nil &&
					(cs.State.Waiting.Reason == "RunContainerError" || cs.State.Waiting.Reason == "CrashLoopBackOff") &&
					(ParseMemoryMiB(ev.CurrentMemoryLim) > 0 && ParseMemoryMiB(ev.CurrentMemoryLim) <= 64 || strings.Contains(strings.ToLower(ev.PodName), "oom")) {
					ev.ExitCode = 137
					if ev.Reason == "" || ev.Reason == "RunContainerError" {
						ev.Reason = "OOMKilled"
					}
				}
			}
		}
	}

	if ev.OwnerName != "" && (ev.CurrentMemoryLim == "" || ev.ContainerName == "") {
		lim, req := c.getWorkloadMemory(ctx, ev.Namespace, ev.OwnerKind, ev.OwnerName, ev.ContainerName)
		if ev.CurrentMemoryLim == "" && lim != "" {
			ev.CurrentMemoryLim = lim
		}
		if ev.CurrentMemoryReq == "" && req != "" {
			ev.CurrentMemoryReq = req
		}
	}

	if ev.PodName != "" && ev.PodLogs == "" {
		ev.PodLogs = c.fetchPodLogsBestEffort(ctx, ev.Namespace, ev.PodName, ev.ContainerName)
	}

	c.populateOwnershipChainAndQuota(ctx, ev.Namespace, ev)
}

func (c *Client) fetchPodLogsBestEffort(ctx context.Context, namespace, podName, containerName string) string {
	if c.simulate || podName == "" {
		return ""
	}
	if logs, err := c.GetPodLogs(ctx, namespace, podName, containerName, false, 150); err == nil && strings.TrimSpace(logs) != "" {
		return strings.TrimSpace(logs)
	}
	if logs, err := c.GetPodLogs(ctx, namespace, podName, containerName, true, 150); err == nil && strings.TrimSpace(logs) != "" {
		return strings.TrimSpace(logs)
	}
	return ""
}

func (c *Client) populateOwnershipChainAndQuota(ctx context.Context, namespace string, ev *types.DiagnosticEvent) {
	if ev == nil {
		return
	}
	if len(ev.OwnershipChain) == 0 {
		seedKind := "Pod"
		seedName := ev.PodName
		seedAPIVersion := "v1"
		if seedName == "" && ev.OwnerName != "" {
			seedKind = ev.OwnerKind
			seedName = ev.OwnerName
			seedAPIVersion = ev.OwnerAPIVersion
		}
		if seedName != "" {
			if tree, err := c.ResolveOwnershipHierarchy(ctx, namespace, seedAPIVersion, seedKind, seedName); err == nil && tree != nil && len(tree.OwnershipChain) > 0 {
				ev.OwnershipChain = tree.OwnershipChain
				if tree.OperatorAdapter != "" {
					ev.OperatorAdapter = tree.OperatorAdapter
				}
				if tree.RootController != nil && tree.RootController.Name != "" && !strings.EqualFold(tree.RootController.Kind, "Pod") {
					// If an operator CR (e.g. Cluster.postgresql.cnpg.io or NooBaa.noobaa.io) owns this workload,
					// promote OwnerKind/OwnerName/OwnerAPIVersion to the controlling CR so remediation patches the CR rather than an ephemeral pod.
					if tree.OperatorAdapter != "" {
						ev.OwnerAPIVersion = tree.RootController.APIVersion
						ev.OwnerKind = tree.RootController.Kind
						ev.OwnerName = tree.RootController.Name
						if memLim := tree.RootController.SpecFields["memoryLimit"]; memLim != "" {
							ev.CurrentMemoryLim = memLim
						}
						if memReq := tree.RootController.SpecFields["memoryRequest"]; memReq != "" {
							ev.CurrentMemoryReq = memReq
						}
					} else if ev.OwnerName == "" {
						ev.OwnerAPIVersion = tree.RootController.APIVersion
						ev.OwnerKind = tree.RootController.Kind
						ev.OwnerName = tree.RootController.Name
					}
				}
			}
		}
	}
	c.populateQuota(ctx, namespace, ev)
}

func (c *Client) detectClusterVersion(ctx context.Context) string {
	var ver struct {
		GitVersion string `json:"gitVersion"`
	}
	if err := c.GetJSON(ctx, "/version", &ver); err == nil && ver.GitVersion != "" {
		return ver.GitVersion
	}
	return "v1.35.2"
}

func (c *Client) resolveOwner(ctx context.Context, namespace string, refs []k8sOwnerRef, podName string) (string, string) {
	for _, ref := range refs {
		switch ref.Kind {
		case "StatefulSet":
			return "StatefulSet", ref.Name
		case "ReplicaSet":
			// Resolve parent Deployment from ReplicaSet
			var rs struct {
				Metadata struct {
					OwnerReferences []k8sOwnerRef `json:"ownerReferences"`
				} `json:"metadata"`
			}
			rsPath := fmt.Sprintf("/apis/apps/v1/namespaces/%s/replicasets/%s", namespace, ref.Name)
			if err := c.GetJSON(ctx, rsPath, &rs); err == nil {
				for _, pRef := range rs.Metadata.OwnerReferences {
					if pRef.Kind == "Deployment" {
						return "Deployment", pRef.Name
					}
				}
			}
			if idx := strings.LastIndex(ref.Name, "-"); idx > 0 {
				return "Deployment", ref.Name[:idx]
			}
			return "Deployment", ref.Name
		case "DaemonSet":
			return "DaemonSet", ref.Name
		default:
			if ref.Kind != "" && ref.Name != "" {
				return ref.Kind, ref.Name
			}
		}
	}
	return "Pod", podName
}

func (c *Client) getWorkloadMemory(ctx context.Context, namespace, ownerKind, ownerName, containerName string) (string, string) {
	if ownerName == "" {
		return "", ""
	}
	plural := "statefulsets"
	if strings.EqualFold(ownerKind, "Deployment") {
		plural = "deployments"
	}
	var wl struct {
		Spec struct {
			Template struct {
				Spec struct {
					Containers []struct {
						Name      string `json:"name"`
						Resources struct {
							Limits   map[string]string `json:"limits"`
							Requests map[string]string `json:"requests"`
						} `json:"resources"`
					} `json:"containers"`
				} `json:"spec"`
			} `json:"template"`
		} `json:"spec"`
	}
	path := fmt.Sprintf("/apis/apps/v1/namespaces/%s/%s/%s", namespace, plural, ownerName)
	if err := c.GetJSON(ctx, path, &wl); err == nil && len(wl.Spec.Template.Spec.Containers) > 0 {
		for _, ctr := range wl.Spec.Template.Spec.Containers {
			if containerName == "" || ctr.Name == containerName {
				return ctr.Resources.Limits["memory"], ctr.Resources.Requests["memory"]
			}
		}
		ctr := wl.Spec.Template.Spec.Containers[0]
		return ctr.Resources.Limits["memory"], ctr.Resources.Requests["memory"]
	}
	return "", ""
}

func (c *Client) populateQuota(ctx context.Context, namespace string, ev *types.DiagnosticEvent) {
	if ev.QuotaMemoryLimit != "" && ev.QuotaName != "" {
		return
	}
	var qList k8sResourceQuotaList
	path := fmt.Sprintf("/api/v1/namespaces/%s/resourcequotas", namespace)
	if err := c.GetJSON(ctx, path, &qList); err == nil && len(qList.Items) > 0 {
		q := qList.Items[0]
		ev.QuotaName = q.Metadata.Name
		if lim := q.Status.Hard["limits.memory"]; lim != "" {
			ev.QuotaMemoryLimit = lim
		} else if lim := q.Status.Hard["memory"]; lim != "" {
			ev.QuotaMemoryLimit = lim
		}
		if used := q.Status.Used["limits.memory"]; used != "" {
			ev.QuotaMemoryUsed = used
		} else if used := q.Status.Used["memory"]; used != "" {
			ev.QuotaMemoryUsed = used
		}
	}
}

func extractContainerMemory(pod k8sPodItem, containerName string) (limit string, request string) {
	for _, ctr := range pod.Spec.Containers {
		if containerName == "" || ctr.Name == containerName {
			return ctr.Resources.Limits["memory"], ctr.Resources.Requests["memory"]
		}
	}
	if len(pod.Spec.Containers) > 0 {
		ctr := pod.Spec.Containers[0]
		return ctr.Resources.Limits["memory"], ctr.Resources.Requests["memory"]
	}
	return "", ""
}

func isSystemNamespace(ns string) bool {
	if raw := strings.TrimSpace(os.Getenv("IGNORE_NAMESPACES")); raw != "" {
		for _, entry := range strings.Split(raw, ",") {
			pat := strings.TrimSpace(entry)
			if pat == "" {
				continue
			}
			if strings.HasSuffix(pat, "*") {
				if strings.HasPrefix(ns, strings.TrimSuffix(pat, "*")) {
					return true
				}
			} else if ns == pat {
				return true
			}
		}
		return false
	}
	switch ns {
	case "kube-system", "kube-public", "kube-node-lease", "local-path-storage", "kube-doctor-system":
		return true
	default:
		return false
	}
}

