// Copyright The NRI Plugins Authors. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package resmgr

import (
	"context"
	"errors"
	"testing"

	nriapi "github.com/containerd/nri/pkg/api"
	corev1 "k8s.io/api/core/v1"

	"github.com/containers/nri-plugins/pkg/resmgr/cache"
)

// updatePolicy counts the resource updates it is asked for, and refuses them
// with err. If shares is set, it gives an updated container those CPU shares.
type updatePolicy struct {
	releasePolicy
	updates int
	err     error
	shares  int64
	synced  []int64
}

// Sync records the CPU requests of the containers the policy allocates.
func (p *updatePolicy) Sync(add, _ []cache.Container) error {
	for _, c := range add {
		p.synced = append(p.synced, requestOf(c))
	}
	return nil
}

func (p *updatePolicy) UpdateResources(c cache.Container) error {
	p.updates++
	if p.err == nil && p.shares != 0 {
		c.SetCPUShares(p.shares)
	}
	return p.err
}

// guaranteedResources are the resources the kubelet gives a guaranteed
// container of milliCPU and 100M of memory, as an update carries them.
func guaranteedResources(milliCPU int64) *nriapi.LinuxResources {
	quota, period := cache.MilliCPUToQuota(milliCPU)
	return &nriapi.LinuxResources{
		Cpu: &nriapi.LinuxCPU{
			Shares: nriapi.UInt64(cache.MilliCPUToShares(milliCPU)),
			Quota:  nriapi.Int64(quota),
			Period: nriapi.UInt64(period),
		},
		Memory: &nriapi.LinuxMemory{
			Limit: nriapi.Int64(100 << 20),
		},
	}
}

// newUpdateTest returns a resource manager with a guaranteed container of 1
// CPU, which the policy has pinned to CPUs 2-3, and the policy.
func newUpdateTest(t *testing.T) (*resmgr, *updatePolicy, cache.Container) {
	t.Helper()

	m, _ := newTestUpdate(t, &testStub{})
	pol := &updatePolicy{}
	m.policy = pol
	m.nri.byname = map[string]cache.Container{}
	m.cache.DeleteContainer("test-container")

	res := guaranteedResources(1000)
	res.Cpu.Cpus = "2-3"
	res.Cpu.Mems = "0"
	c, err := m.cache.InsertContainer(&nriapi.Container{
		Id:           "ctr",
		PodSandboxId: "test-pod",
		Name:         "ctr",
		State:        cache.ContainerStateRunning,
		Linux:        &nriapi.LinuxContainer{Resources: res},
	})
	if err != nil {
		t.Fatalf("failed to insert container: %v", err)
	}

	return m, pol, c
}

// updateContainer sends an UpdateContainer of the container with the CPU.
func updateContainer(m *resmgr, c cache.Container, milliCPU int64) ([]*nriapi.ContainerUpdate, error) {
	return m.nri.UpdateContainer(context.Background(), testPodSandbox(),
		&nriapi.Container{Id: c.GetID(), PodSandboxId: c.GetPodID(), Name: c.GetName()},
		guaranteedResources(milliCPU))
}

// updateOf returns the update of the container in a reply.
func updateOf(t *testing.T, updates []*nriapi.ContainerUpdate, c cache.Container) *nriapi.ContainerUpdate {
	t.Helper()
	for _, u := range updates {
		if u.GetContainerId() == c.GetID() {
			return u
		}
	}
	t.Fatalf("no update of %s in the reply %v", c.GetID(), updates)
	return nil
}

func requestOf(c cache.Container) int64 {
	qty := c.GetResourceRequirements().Requests[corev1.ResourceCPU]
	return qty.MilliValue()
}

func TestUpdateContainerCommitsAcceptedUpdate(t *testing.T) {
	m, pol, c := newUpdateTest(t)

	updates, err := updateContainer(m, c, 2000)
	if err != nil {
		t.Fatalf("UpdateContainer failed: %v", err)
	}
	if pol.updates != 1 {
		t.Errorf("policy got %d updates, want 1", pol.updates)
	}
	if got := requestOf(c); got != 2000 {
		t.Errorf("CPU request is %dm after the update, want 2000m", got)
	}
	if _, ok := c.GetResourceUpdates(); ok {
		t.Errorf("an accepted update is still pending")
	}

	// The reply repeats the cpuset which the policy left as it was.
	cpu := updateOf(t, updates, c).GetLinux().GetResources().GetCpu()
	if cpu.GetCpus() != "2-3" || cpu.GetMems() != "0" {
		t.Errorf("reply has cpuset %q and mems %q, want \"2-3\" and \"0\"", cpu.GetCpus(), cpu.GetMems())
	}
}

func TestUpdateContainerRetriesRefusedUpdate(t *testing.T) {
	m, pol, c := newUpdateTest(t)
	pol.err = errors.New("no room")

	for i := 1; i <= 2; i++ {
		if _, err := updateContainer(m, c, 2000); err == nil {
			t.Fatalf("UpdateContainer #%d succeeded, want the error of the policy", i)
		}
		if pol.updates != i {
			t.Fatalf("policy got %d updates after %d refused ones", pol.updates, i)
		}
		if got := requestOf(c); got != 1000 {
			t.Errorf("CPU request is %dm after a refused update, want 1000m", got)
		}
		if _, ok := c.GetResourceUpdates(); ok {
			t.Errorf("a refused update is still pending")
		}
		if got := c.GetCPUQuota(); got != 100000 {
			t.Errorf("CPU quota is %d after a refused update, want 100000", got)
		}
	}

	// Once the policy accepts the retry, it is committed.
	pol.err = nil
	if _, err := updateContainer(m, c, 2000); err != nil {
		t.Fatalf("UpdateContainer failed: %v", err)
	}
	if got := requestOf(c); got != 2000 {
		t.Errorf("CPU request is %dm after the update, want 2000m", got)
	}
}

func TestUpdateContainerRepeatsUpdatedValues(t *testing.T) {
	m, pol, c := newUpdateTest(t)

	if _, err := updateContainer(m, c, 2000); err != nil {
		t.Fatalf("UpdateContainer failed: %v", err)
	}

	// The kubelet repeats an update after a restart, for instance. The
	// reply must carry the values of the update, not those the container
	// was created with.
	updates, err := updateContainer(m, c, 2000)
	if err != nil {
		t.Fatalf("repeated UpdateContainer failed: %v", err)
	}
	if pol.updates != 1 {
		t.Errorf("policy got %d updates, want 1 for an update and its repetition", pol.updates)
	}
	res := updateOf(t, updates, c).GetLinux().GetResources()
	if got := res.GetCpu().GetShares().GetValue(); got != 2048 {
		t.Errorf("reply has CPU shares %d, want 2048", got)
	}
	if got := res.GetCpu().GetQuota().GetValue(); got != 200000 {
		t.Errorf("reply has CPU quota %d, want 200000", got)
	}
	if got := res.GetCpu().GetCpus(); got != "2-3" {
		t.Errorf("reply has cpuset %q, want \"2-3\"", got)
	}
}

func TestUpdateContainerRepeatsValuesOfThePolicy(t *testing.T) {
	m, pol, c := newUpdateTest(t)
	pol.shares = 512

	updates, err := updateContainer(m, c, 2000)
	if err != nil {
		t.Fatalf("UpdateContainer failed: %v", err)
	}
	if got := updateOf(t, updates, c).GetLinux().GetResources().GetCpu().GetShares().GetValue(); got != 512 {
		t.Errorf("reply has CPU shares %d, want 512 of the policy", got)
	}

	// The policy set the shares the runtime has, so a repetition of the
	// update must not replace them with those of the kubelet.
	updates, err = updateContainer(m, c, 2000)
	if err != nil {
		t.Fatalf("repeated UpdateContainer failed: %v", err)
	}
	if got := updateOf(t, updates, c).GetLinux().GetResources().GetCpu().GetShares().GetValue(); got != 512 {
		t.Errorf("reply to the repetition has CPU shares %d, want 512 of the policy", got)
	}
}

func TestSynchronizeTakesResizeWhilePluginWasAway(t *testing.T) {
	m, pol, c := newUpdateTest(t)

	// The runtime resized the container to 2 CPUs while the plugin was not
	// running, and keeps the cpuset of the policy.
	res := guaranteedResources(2000)
	res.Cpu.Cpus = "2-3"
	_, err := m.nri.Synchronize(context.Background(), []*nriapi.PodSandbox{testPodSandbox()},
		[]*nriapi.Container{{
			Id:           c.GetID(),
			PodSandboxId: c.GetPodID(),
			Name:         c.GetName(),
			State:        cache.ContainerStateRunning,
			Linux:        &nriapi.LinuxContainer{Resources: res},
		}})
	if err != nil {
		t.Fatalf("Synchronize failed: %v", err)
	}
	if len(pol.synced) != 1 || pol.synced[0] != 2000 {
		t.Errorf("policy synchronized with CPU requests %v, want [2000]", pol.synced)
	}
}
