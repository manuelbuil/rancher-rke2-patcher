package controller

import (
	"context"
	"errors"
	"testing"
	"time"

	v1alpha1 "github.com/rancher/rke2-patcher/api/v1alpha1"
	"github.com/rancher/rke2-patcher/internal/components"
	"github.com/rancher/rke2-patcher/internal/cve"
	"github.com/rancher/rke2-patcher/internal/kube"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

const scannedImage = "rancher/hardened-traefik"
const scannedTag = "v3.3.4-build20260801"

// fakeScanner is an in-memory prime/running-image/scanner stub, mirroring fakeCluster's role in
// imagepatch_controller_test.go but scoped to what the CVE scan reconciler needs.
type fakeScanner struct {
	prime           bool
	primeErr        error
	images          []string
	runningImgErr   error
	cves            cve.ResultCVEs
	scanErr         error
	scannedImageRef string
}

func (f *fakeScanner) ops() CveScanOperations {
	return CveScanOperations{
		PrimeEnabled: func(string) (bool, error) {
			if f.primeErr != nil {
				return false, f.primeErr
			}
			return f.prime, nil
		},
		RunningImages: func(components.Component) ([]kube.PodImageSummary, error) {
			if f.runningImgErr != nil {
				return nil, f.runningImgErr
			}
			summaries := make([]kube.PodImageSummary, 0, len(f.images))
			for _, image := range f.images {
				summaries = append(summaries, kube.PodImageSummary{Image: image, Count: 1})
			}
			return summaries, nil
		},
		ScanImage: func(image string) (cve.ResultCVEs, error) {
			f.scannedImageRef = image
			if f.scanErr != nil {
				return cve.ResultCVEs{}, f.scanErr
			}
			return f.cves, nil
		},
	}
}

func newTestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatalf("failed to build scheme: %v", err)
	}
	return scheme
}

func newReconciler(t *testing.T, scanner *fakeScanner, objects ...client.Object) (*CveScanReconciler, client.Client) {
	t.Helper()
	fakeClient := fake.NewClientBuilder().
		WithScheme(newTestScheme(t)).
		WithObjects(objects...).
		WithStatusSubresource(&v1alpha1.ComponentCveReport{}).
		Build()

	return &CveScanReconciler{
		Client: fakeClient,
		Ops:    scanner.ops(),
	}, fakeClient
}

func runReconcile(t *testing.T, r *CveScanReconciler) ctrl.Result {
	t.Helper()
	result, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKey{Name: v1alpha1.CveScanPolicyName}})
	if err != nil {
		t.Fatalf("Reconcile failed: %v", err)
	}
	return result
}

func newPolicy(opts ...func(*v1alpha1.CveScanPolicy)) *v1alpha1.CveScanPolicy {
	policy := &v1alpha1.CveScanPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:              v1alpha1.CveScanPolicyName,
			CreationTimestamp: metav1.NewTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)),
		},
		Spec: v1alpha1.CveScanPolicySpec{
			Components: []string{"rke2-traefik"},
			Schedule:   "0 0 * * *",
		},
	}
	for _, opt := range opts {
		opt(policy)
	}
	return policy
}

// A component never scanned before is due only after one full Schedule interval from the
// policy's creation, not immediately - the CronJob-style first-scan behavior the ADR settled on.
func TestFirstScanWaitsForFullInterval(t *testing.T) {
	scanner := &fakeScanner{prime: true, images: []string{scannedImage + ":" + scannedTag}}
	policy := newPolicy()
	r, c := newReconciler(t, scanner, policy)
	r.Clock = func() time.Time { return policy.CreationTimestamp.Time.Add(time.Hour) }

	runReconcile(t, r)

	var report v1alpha1.ComponentCveReport
	err := c.Get(context.Background(), client.ObjectKey{Name: "rke2-traefik"}, &report)
	if err == nil {
		t.Fatalf("expected no ComponentCveReport before the first full schedule interval, got %+v", report.Status)
	}
	if scanner.scannedImageRef != "" {
		t.Fatalf("expected no scan to have run, but image %q was scanned", scanner.scannedImageRef)
	}
}

func TestScansOnceIntervalElapsed(t *testing.T) {
	scanner := &fakeScanner{
		prime:  true,
		images: []string{scannedImage + ":" + scannedTag},
		cves:   cve.ResultCVEs{CVEs: []cve.Vulnerability{{ID: "CVE-2026-1", Severity: "CRITICAL"}, {ID: "CVE-2026-2", Severity: "HIGH"}}},
	}
	policy := newPolicy()
	r, c := newReconciler(t, scanner, policy)
	r.Clock = func() time.Time { return policy.CreationTimestamp.Time.Add(25 * time.Hour) }

	runReconcile(t, r)

	var report v1alpha1.ComponentCveReport
	if err := c.Get(context.Background(), client.ObjectKey{Name: "rke2-traefik"}, &report); err != nil {
		t.Fatalf("expected a ComponentCveReport to be written: %v", err)
	}
	if report.Status.ScannedImage != scannedImage || report.Status.ScannedTag != scannedTag {
		t.Fatalf("unexpected scanned image/tag: %+v", report.Status)
	}
	if report.Status.CriticalCount != 1 || report.Status.HighCount != 1 {
		t.Fatalf("unexpected severity counts: %+v", report.Status)
	}
	ready := meta.FindStatusCondition(report.Status.Conditions, v1alpha1.ConditionReady)
	if ready == nil || ready.Status != metav1.ConditionTrue {
		t.Fatalf("expected Ready=True, got %+v", ready)
	}
}

// A non-prime cluster blocks the scan (NotPrime), consistent with every other command/controller
// path in this repo gating on global.prime.enabled.
func TestNonPrimeBlocksScan(t *testing.T) {
	scanner := &fakeScanner{prime: false, images: []string{scannedImage + ":" + scannedTag}}
	policy := newPolicy()
	r, c := newReconciler(t, scanner, policy)
	r.Clock = func() time.Time { return policy.CreationTimestamp.Time.Add(25 * time.Hour) }

	runReconcile(t, r)

	var report v1alpha1.ComponentCveReport
	if err := c.Get(context.Background(), client.ObjectKey{Name: "rke2-traefik"}, &report); err != nil {
		t.Fatalf("expected a ComponentCveReport to be written even when blocked: %v", err)
	}
	ready := meta.FindStatusCondition(report.Status.Conditions, v1alpha1.ConditionReady)
	if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "NotPrime" {
		t.Fatalf("expected Ready=False/NotPrime, got %+v", ready)
	}
	if scanner.scannedImageRef != "" {
		t.Fatalf("expected no scan to have run on a non-prime cluster")
	}
}

// Suspend just skips scanning; it does not touch existing reports.
func TestSuspendSkipsScanning(t *testing.T) {
	scanner := &fakeScanner{prime: true, images: []string{scannedImage + ":" + scannedTag}}
	policy := newPolicy(func(p *v1alpha1.CveScanPolicy) { p.Spec.Suspend = true })
	r, _ := newReconciler(t, scanner, policy)
	r.Clock = func() time.Time { return policy.CreationTimestamp.Time.Add(25 * time.Hour) }

	runReconcile(t, r)

	if scanner.scannedImageRef != "" {
		t.Fatalf("expected no scan to have run while suspended")
	}
}

// Removing a component from spec.components deletes its now-unmanaged ComponentCveReport, but
// deleting the policy itself must not cascade: reports are not owner-referenced to it.
func TestOrphanReportIsDeletedWhenComponentRemoved(t *testing.T) {
	scanner := &fakeScanner{prime: true, images: []string{scannedImage + ":" + scannedTag}}
	policy := newPolicy(func(p *v1alpha1.CveScanPolicy) { p.Spec.Components = []string{"rke2-coredns"} })
	existing := &v1alpha1.ComponentCveReport{ObjectMeta: metav1.ObjectMeta{Name: "rke2-traefik"}}
	r, c := newReconciler(t, scanner, policy, existing)
	r.Clock = func() time.Time { return policy.CreationTimestamp.Time.Add(25 * time.Hour) }

	runReconcile(t, r)

	var report v1alpha1.ComponentCveReport
	err := c.Get(context.Background(), client.ObjectKey{Name: "rke2-traefik"}, &report)
	if err == nil {
		t.Fatalf("expected the orphaned ComponentCveReport to be deleted")
	}
}

// A singleton CveScanPolicy with any other name is ignored by the controller - the CRD's
// XValidation rule should make this unreachable in practice, but the reconciler defends anyway.
func TestIgnoresNonDefaultPolicyName(t *testing.T) {
	scanner := &fakeScanner{prime: true, images: []string{scannedImage + ":" + scannedTag}}
	r, _ := newReconciler(t, scanner)

	result, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKey{Name: "not-default"}})
	if err != nil {
		t.Fatalf("Reconcile failed: %v", err)
	}
	if result.RequeueAfter != 0 || result.Requeue {
		t.Fatalf("expected a no-op result, got %+v", result)
	}
	if scanner.scannedImageRef != "" {
		t.Fatalf("expected no scan to have run")
	}
}

func TestInvalidScheduleIsNotFatal(t *testing.T) {
	scanner := &fakeScanner{prime: true, images: []string{scannedImage + ":" + scannedTag}}
	policy := newPolicy(func(p *v1alpha1.CveScanPolicy) { p.Spec.Schedule = "not a cron expression" })
	r, _ := newReconciler(t, scanner, policy)

	result := runReconcile(t, r)
	if result.RequeueAfter <= 0 {
		t.Fatalf("expected a requeue after an invalid schedule, got %+v", result)
	}
	if scanner.scannedImageRef != "" {
		t.Fatalf("expected no scan to have run with an invalid schedule")
	}
}

func TestRunningImagesUnavailableDoesNotFailReconcile(t *testing.T) {
	scanner := &fakeScanner{prime: true, runningImgErr: errors.New("transient read error")}
	policy := newPolicy()
	r, c := newReconciler(t, scanner, policy)
	r.Clock = func() time.Time { return policy.CreationTimestamp.Time.Add(25 * time.Hour) }

	runReconcile(t, r)

	var report v1alpha1.ComponentCveReport
	if err := c.Get(context.Background(), client.ObjectKey{Name: "rke2-traefik"}, &report); err != nil {
		t.Fatalf("expected a ComponentCveReport to be written: %v", err)
	}
	ready := meta.FindStatusCondition(report.Status.Conditions, v1alpha1.ConditionReady)
	if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "RunningImagesUnavailable" {
		t.Fatalf("expected Ready=False/RunningImagesUnavailable, got %+v", ready)
	}
}
