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

package balloons

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/containers/nri-plugins/pkg/resmgr/cache"
	harness "github.com/containers/nri-plugins/pkg/testutils/e2eish"
)

// resizeConfig has a balloon type of a fixed size, one which grows and
// shrinks freely, and one of which there can be only one balloon.
const resizeConfig = `
config:
  balloonTypes:
  - name: fixed4
    minCPUs: 4
    maxCPUs: 4
  - name: dynamic
  - name: single
    maxCPUs: 3
    maxBalloons: 1
`

// launchResize launches the policy with the base configuration and the
// given one.
func launchResize(t *testing.T, config string) *harness.Script {
	t.Helper()
	s := harness.NewScript(t, e2eishPlugin)
	s.Launch(testTopology, testBaseConfig, config)
	return s
}

// createIn creates a guaranteed pod of one container with the CPU in a
// balloon of the type.
func createIn(s *harness.Script, balloonType, cpu string) {
	s.CreateGuaranteed(harness.PodSpec{CPU: cpu, Annotations: map[string]string{balloonKey: balloonType}})
}

// resize resizes the container of a pod in place to milliCPU, as the
// resize-cpu helper of the e2e tests does, and returns the error of the
// policy if it refuses the resize.
func resize(s *harness.Script, pod string, milliCPU int64) error {
	return s.Harness().ResizeContainer(pod, pod+"c0", harness.Resources{CPUReq: milliCPU, CPULim: milliCPU})
}

// policyOf returns the policy of the script.
func policyOf(s *harness.Script) *balloons {
	return s.Harness().Policy.(*balloons)
}

// requestOf returns the committed CPU request of a container, in mCPU.
func requestOf(s *harness.Script, ctr string) int {
	return milliCpuRequest(s.Harness().Ctrs[ctr].GetResourceRequirements())
}

// balloonOf returns the name of the balloon of a container.
func balloonOf(s *harness.Script, ctr string) string {
	bln := policyOf(s).balloonByContainer(s.Harness().Ctrs[ctr])
	if bln == nil {
		return ""
	}
	return bln.PrettyName()
}

// stateOf describes the CPU assignment of the policy and the cpusets of all
// containers, for comparing the states before and after a refused resize.
func stateOf(s *harness.Script) string {
	p := policyOf(s)
	b := &strings.Builder{}
	var describe func(bln *Balloon, indent string)
	describe = func(bln *Balloon, indent string) {
		var ctrs []string
		for _, id := range bln.ContainerIDs() {
			if c, ok := p.cch.LookupContainer(id); ok {
				ctrs = append(ctrs, c.GetName())
			}
		}
		slices.Sort(ctrs)
		fmt.Fprintf(b, "%s%s cpus=%s shared=%s mems=%s containers=%v\n",
			indent, bln.PrettyName(), bln.Cpus, bln.SharedIdleCpus, bln.Mems, ctrs)
		for _, comp := range bln.components {
			describe(comp, indent+"  ")
		}
	}
	for _, bln := range p.balloons {
		describe(bln, "")
	}
	fmt.Fprintf(b, "free=%s\n", p.freeCpus)
	for _, name := range s.Harness().Running() {
		c := s.Harness().Ctrs[name]
		fmt.Fprintf(b, "%s cpus=%s mems=%s request=%d\n",
			name, c.GetCpusetCpus(), c.GetCpusetMems(), milliCpuRequest(c.GetResourceRequirements()))
	}
	return b.String()
}

// TestResizeFitsInBalloon: a 1-CPU container of two in a balloon of 4 CPUs
// grows to 2 CPUs. Nothing has to change.
func TestResizeFitsInBalloon(t *testing.T) {
	s := launchResize(t, resizeConfig)
	createIn(s, "fixed4", "1")
	createIn(s, "fixed4", "1")
	require.Equal(t, s.CPUs("pod0c0"), s.CPUs("pod1c0"))
	before := stateOf(s)

	require.NoError(t, resize(s, "pod0", 2000))
	require.Equal(t, 2000, requestOf(s, "pod0c0"))
	// The containers are listed by name after the balloons, so the first
	// request is that of pod0c0.
	require.Equal(t, strings.Replace(before, "request=1000", "request=2000", 1), stateOf(s),
		"a resize which fits changed the CPU assignment")
}

// TestResizeInflatesAndDeflatesBalloon: a container in a balloon type with no
// fixed size grows and shrinks back. Its balloon follows it, the containers
// of other balloons keep their CPUs.
func TestResizeInflatesAndDeflatesBalloon(t *testing.T) {
	s := launchResize(t, resizeConfig)
	createIn(s, "dynamic", "1")
	createIn(s, "fixed4", "1")
	other := s.CPUs("pod1c0")
	require.Len(t, s.CPUs("pod0c0"), 1)

	require.NoError(t, resize(s, "pod0", 3000))
	require.Len(t, s.CPUs("pod0c0"), 3)
	require.Equal(t, "dynamic[0]", balloonOf(s, "pod0c0"))
	require.Equal(t, other, s.CPUs("pod1c0"))

	require.NoError(t, resize(s, "pod0", 1000))
	require.Len(t, s.CPUs("pod0c0"), 1)
	require.Equal(t, other, s.CPUs("pod1c0"))
	require.Equal(t, 1000, requestOf(s, "pod0c0"))
}

// TestResizeMovesContainer: a 1-CPU and a 2-CPU container are in a balloon
// of 4 CPUs, and the 2-CPU container grows to 4 CPUs. It moves to a new
// balloon, the other container keeps its CPUs.
func TestResizeMovesContainer(t *testing.T) {
	s := launchResize(t, resizeConfig)
	createIn(s, "fixed4", "1")
	createIn(s, "fixed4", "2")
	stays := s.CPUs("pod0c0")
	require.Equal(t, stays, s.CPUs("pod1c0"))
	// The harness leaves the adjustment of the creation pending.
	s.Harness().Ctrs["pod1c0"].GetPendingAdjustment()

	require.NoError(t, resize(s, "pod1", 4000))
	require.Equal(t, stays, s.CPUs("pod0c0"))
	require.Len(t, s.CPUs("pod1c0"), 4)
	harness.RequireDisjoint(t, s.CPUs("pod0c0"), s.CPUs("pod1c0"))
	require.Equal(t, "fixed4[0]", balloonOf(s, "pod0c0"))
	require.Equal(t, "fixed4[1]", balloonOf(s, "pod1c0"))
	require.Equal(t, 4000, requestOf(s, "pod1c0"))

	// The policy leaves the CPU shares of the moved container to the
	// kubelet, which has set them for the new size.
	cpu := s.Harness().Ctrs["pod1c0"].PeekPendingUpdate().GetLinux().GetResources().GetCpu()
	require.NotEmpty(t, cpu.GetCpus())
	require.Nil(t, cpu.GetShares())
}

// TestResizeRefusedChangesNothing: a container grows beyond the size of its
// fixed-size balloon, and a new balloon of the type would be too small too.
// The new balloon takes CPUs which another balloon shares as idle CPUs before
// it turns out too small. After the refusal everything is as it was.
func TestResizeRefusedChangesNothing(t *testing.T) {
	s := launchResize(t, `
config:
  balloonTypes:
  - name: sharer
    shareIdleCPUsInSame: system
  - name: fixed4
    minCPUs: 4
    maxCPUs: 4
  - name: dynamic
`)
	createIn(s, "sharer", "1")
	createIn(s, "fixed4", "1")
	createIn(s, "fixed4", "1")
	createIn(s, "dynamic", "2")
	before := stateOf(s)

	err := resize(s, "pod1", 5000)
	require.ErrorContains(t, err, "cannot resize container")
	require.ErrorContains(t, err, "fixed4[0]")
	require.Equal(t, before, stateOf(s))
	_, pending := s.Harness().Ctrs["pod1c0"].GetResourceUpdates()
	require.False(t, pending, "a refused update is still pending")
}

// TestResizeRefusedAloneInBalloon: the release of a container which is alone
// in its balloon deletes the balloon. After a refused resize the balloon is
// back, with its instance number and CPUs.
func TestResizeRefusedAloneInBalloon(t *testing.T) {
	s := launchResize(t, `
config:
  balloonTypes:
  - name: sharer
    shareIdleCPUsInSame: package
  - name: fixed4
    minCPUs: 4
    maxCPUs: 4
`)
	createIn(s, "sharer", "1")
	createIn(s, "fixed4", "1")
	createIn(s, "fixed4", "4")
	require.Equal(t, "fixed4[1]", balloonOf(s, "pod2c0"))
	before := stateOf(s)

	require.Error(t, resize(s, "pod2", 6000))
	require.Equal(t, before, stateOf(s))
	require.Equal(t, "fixed4[1]", balloonOf(s, "pod2c0"))
}

// TestResizeRefusedInPrecreatedBalloon: a container is alone in a balloon
// which stays when it is empty. Releasing the container leaves the balloon
// empty, and an empty balloon takes a container whatever its size, so the
// move would put the container back into its own balloon, too small for it.
// The resize is refused instead.
func TestResizeRefusedInPrecreatedBalloon(t *testing.T) {
	s := launchResize(t, `
config:
  balloonTypes:
  - name: pre
    minBalloons: 1
    maxBalloons: 1
    maxCPUs: 2
`)
	createIn(s, "pre", "1")
	before := stateOf(s)

	require.ErrorContains(t, resize(s, "pod0", 3000), "too small")
	require.Equal(t, before, stateOf(s))
	require.Equal(t, 1000, requestOf(s, "pod0c0"))
}

// TestResizeRefusalIsRemembered: the kubelet repeats a refused resize. The
// repetition is refused without a new attempt until something changes, and a
// release of another container lets it succeed.
func TestResizeRefusalIsRemembered(t *testing.T) {
	s := launchResize(t, resizeConfig)
	createIn(s, "single", "1")
	createIn(s, "single", "2")
	before := stateOf(s)

	require.Error(t, resize(s, "pod0", 2000))
	changes := policyOf(s).changes
	require.Error(t, resize(s, "pod0", 2000))
	require.Equal(t, changes, policyOf(s).changes, "a repeated refusal tried the resize again")
	require.Equal(t, before, stateOf(s))

	// Deleting pod1 frees CPUs, and the harness retries the refused resize
	// as the kubelet does.
	s.DeletePods("default", "pod1")
	require.Equal(t, 2000, requestOf(s, "pod0c0"))
	require.Len(t, s.CPUs("pod0c0"), 2)
	require.Empty(t, policyOf(s).refusedResizes)
}

// TestResizeCompositeBalloon: a container in a composite balloon grows,
// shrinks, and grows beyond the size the components allow.
func TestResizeCompositeBalloon(t *testing.T) {
	s := launchResize(t, `
config:
  balloonTypes:
  - name: part-a
    maxCPUs: 2
  - name: part-b
    maxCPUs: 2
  - name: both
    maxBalloons: 1
    components:
    - balloonType: part-a
    - balloonType: part-b
`)
	createIn(s, "both", "1")
	require.Len(t, s.CPUs("pod0c0"), 2)

	require.NoError(t, resize(s, "pod0", 3000))
	require.Len(t, s.CPUs("pod0c0"), 4)

	require.NoError(t, resize(s, "pod0", 1000))
	require.Len(t, s.CPUs("pod0c0"), 2)
	before := stateOf(s)

	require.Error(t, resize(s, "pod0", 5000))
	require.Equal(t, before, stateOf(s))
}

// TestResizeWithoutCPURequestChange: a resize which changes no CPU request,
// and a resize of a container which is in no balloon, are accepted and change
// nothing.
func TestResizeWithoutCPURequestChange(t *testing.T) {
	s := launchResize(t, resizeConfig)
	createIn(s, "dynamic", "1")
	s.CreateGuaranteed(harness.PodSpec{CPU: "1", Annotations: map[string]string{
		cache.PreserveCpuKey: "true",
	}})
	require.Empty(t, balloonOf(s, "pod1c0"), "the preserved container is in a balloon")
	before := stateOf(s)

	require.NoError(t, s.Harness().ResizeContainer("pod0", "pod0c0",
		harness.Resources{CPUReq: 1000, CPULim: 1000, MemReq: 200 << 20, MemLim: 200 << 20}),
		"a memory resize was refused")
	require.NoError(t, resize(s, "pod1", 3000), "a resize of a preserved container was refused")
	// The containers are listed by name after the balloons, so the second
	// request is that of pod1c0.
	after := strings.Replace(before, "request=1000", "request=3000", 2)
	after = strings.Replace(after, "request=3000", "request=1000", 1)
	require.Equal(t, after, stateOf(s))
}

// TestResizeGainsCPURequest: a burstable container with no CPU request gets
// one, which its balloon grows for.
func TestResizeGainsCPURequest(t *testing.T) {
	s := launchResize(t, resizeConfig)
	s.CreateBurstable(harness.PodSpec{
		CPUReq:      "0",
		CPULim:      "0",
		Annotations: map[string]string{balloonKey: "dynamic"},
	})
	require.Equal(t, 0, requestOf(s, "pod0c0"))
	require.Len(t, s.CPUs("pod0c0"), 1)

	require.NoError(t, s.Harness().ResizeContainer("pod0", "pod0c0", harness.Resources{CPUReq: 2000}))
	require.Equal(t, 2000, requestOf(s, "pod0c0"))
	require.Len(t, s.CPUs("pod0c0"), 2)
}

// TestResizeSurvivesSyncAndReconfigure: the policy allocates all containers
// again when it synchronizes and when its configuration changes. A resized
// container keeps its new size.
func TestResizeSurvivesSyncAndReconfigure(t *testing.T) {
	s := launchResize(t, resizeConfig)
	createIn(s, "dynamic", "1")
	require.NoError(t, resize(s, "pod0", 3000))
	require.Len(t, s.CPUs("pod0c0"), 3)

	p := policyOf(s)
	ctrs := []cache.Container{s.Harness().Ctrs["pod0c0"]}
	require.NoError(t, p.Sync(ctrs, ctrs))
	require.Len(t, s.CPUs("pod0c0"), 3)

	cfg := p.bpoptions.DeepCopy()
	cfg.BalloonDefs = append(cfg.BalloonDefs, &BalloonDef{Name: "another"})
	require.NoError(t, p.Reconfigure(cfg))
	require.Len(t, s.CPUs("pod0c0"), 3)
}

// TestResizeRefusedKeepsMemoryNodes: the memory nodes of a container grow
// with its balloon but do not shrink with it. A refused resize leaves them as
// they are, although the attempt allocates the memory of the container again.
func TestResizeRefusedKeepsMemoryNodes(t *testing.T) {
	s := launchResize(t, `
config:
  balloonTypes:
  - name: cap6
    maxCPUs: 6
`)
	createIn(s, "cap6", "1")
	// The harness leaves the adjustment of the creation pending.
	s.Harness().Ctrs["pod0c0"].GetPendingAdjustment()
	require.NoError(t, resize(s, "pod0", 6000))
	require.NoError(t, resize(s, "pod0", 1000))
	require.Len(t, s.CPUs("pod0c0"), 1)
	require.Greater(t, len(s.Mems("pod0c0")), 1, "the memory nodes of pod0c0 shrank with its balloon")
	before := stateOf(s)

	require.Error(t, resize(s, "pod0", 7000))
	require.Equal(t, before, stateOf(s))
	mems := s.Harness().Ctrs["pod0c0"].PeekPendingUpdate().GetLinux().GetResources().GetCpu().GetMems()
	require.Equal(t, s.Harness().Ctrs["pod0c0"].GetCpusetMems(), mems,
		"the pending update of pod0c0 has other memory nodes than pod0c0")
}

// TestResizeRefusalsOfTwoContainersAreRemembered: the kubelet retries the
// refused resizes of two containers in turn. An attempt for one, which fails
// and changes nothing, does not make the other one try again.
func TestResizeRefusalsOfTwoContainersAreRemembered(t *testing.T) {
	s := launchResize(t, resizeConfig)
	createIn(s, "single", "1")
	createIn(s, "single", "2")
	require.Error(t, resize(s, "pod0", 2000))
	require.Error(t, resize(s, "pod1", 3000))
	changes := policyOf(s).changes

	require.Error(t, resize(s, "pod0", 2000))
	require.Error(t, resize(s, "pod1", 3000))
	require.Equal(t, changes, policyOf(s).changes, "a repeated refusal tried the resize again")
}

// TestResizeContainersOfPod: the kubelet resizes the containers of a pod one
// at a time, the decreases first, so the balloon has room for the increases.
func TestResizeContainersOfPod(t *testing.T) {
	s := launchResize(t, resizeConfig)
	s.CreateGuaranteed(harness.PodSpec{CPU: "2", ContCount: 2, Annotations: map[string]string{balloonKey: "fixed4"}})
	cpus := s.CPUs("pod0c0")
	require.Equal(t, cpus, s.CPUs("pod0c1"))

	require.NoError(t, s.Harness().ResizeContainer("pod0", "pod0c0", harness.Resources{CPUReq: 1000, CPULim: 1000}))
	require.NoError(t, s.Harness().ResizeContainer("pod0", "pod0c1", harness.Resources{CPUReq: 3000, CPULim: 3000}))
	require.Equal(t, cpus, s.CPUs("pod0c0"))
	require.Equal(t, cpus, s.CPUs("pod0c1"))
	require.Equal(t, 3000, requestOf(s, "pod0c1"))
}

// TestResizeRefusedKeepsMemoryNodesOfOthers: a failed attempt to move a
// container frees CPUs, which a balloon sharing idle CPUs takes for a while.
// Its container keeps the memory nodes it had.
func TestResizeRefusedKeepsMemoryNodesOfOthers(t *testing.T) {
	s := launchResize(t, `
config:
  balloonTypes:
  - name: sharer
    shareIdleCPUsInSame: system
  - name: fixed4
    minCPUs: 4
    maxCPUs: 4
  - name: dynamic
`)
	createIn(s, "fixed4", "1")
	createIn(s, "fixed4", "4")
	createIn(s, "fixed4", "4")
	createIn(s, "dynamic", "2")
	createIn(s, "sharer", "1")
	before := stateOf(s)

	require.Error(t, resize(s, "pod1", 5000))
	require.Equal(t, before, stateOf(s))
}

// TestResizeShrinkMakesRoomForRefused: a resize refused for lack of room
// succeeds when another container of the balloon shrinks.
func TestResizeShrinkMakesRoomForRefused(t *testing.T) {
	s := launchResize(t, resizeConfig)
	createIn(s, "single", "1")
	createIn(s, "single", "2")
	require.Error(t, resize(s, "pod0", 2000))

	// The harness retries the refused resize after the shrink, as the
	// kubelet does.
	require.NoError(t, resize(s, "pod1", 1000))
	require.Equal(t, 2000, requestOf(s, "pod0c0"))
	require.Len(t, s.CPUs("pod0c0"), 3)
	require.Equal(t, s.CPUs("pod0c0"), s.CPUs("pod1c0"))
}

// TestResizeRefusalIsOfOneRequest: a remembered refusal does not refuse a
// smaller request which fits.
func TestResizeRefusalIsOfOneRequest(t *testing.T) {
	s := launchResize(t, resizeConfig)
	createIn(s, "single", "1")
	require.Error(t, resize(s, "pod0", 5000))
	require.NoError(t, resize(s, "pod0", 3000))
	require.Len(t, s.CPUs("pod0c0"), 3)
}

// TestResizeMovesToExistingBalloon: a container which grows beyond the room
// of its balloon moves to another balloon of its type which has room.
func TestResizeMovesToExistingBalloon(t *testing.T) {
	s := launchResize(t, resizeConfig)
	createIn(s, "fixed4", "3")
	createIn(s, "fixed4", "1")
	createIn(s, "fixed4", "1")
	require.Equal(t, "fixed4[0]", balloonOf(s, "pod1c0"))
	require.Equal(t, "fixed4[1]", balloonOf(s, "pod2c0"))

	require.NoError(t, resize(s, "pod1", 2000))
	require.Equal(t, "fixed4[1]", balloonOf(s, "pod1c0"))
	require.Equal(t, s.CPUs("pod2c0"), s.CPUs("pod1c0"))
}

// TestResizeCPULimit: a resize of the CPU limit of a burstable container
// alone is accepted and changes nothing.
func TestResizeCPULimit(t *testing.T) {
	s := launchResize(t, resizeConfig)
	s.CreateBurstable(harness.PodSpec{Annotations: map[string]string{balloonKey: "dynamic"}})
	before := stateOf(s)
	require.NoError(t, s.Harness().ResizeContainer("pod0", "pod0c0",
		harness.Resources{CPUReq: 1000, CPULim: 3000, MemReq: 100e6, MemLim: 200e6}))
	require.Equal(t, before, stateOf(s))
}
