# Test in-place resize of the CPU of running containers. When the CPU
# request of a container changes, the policy keeps the container in its
# balloon if the balloon has room or can be resized, moves only the
# resized container to another balloon if not, and refuses the resize if
# no balloon can take the container. A refused resize changes nothing,
# and the kubelet retries it.
#
# resize-cpu sets the CPU request and limit of a container to the same
# value, so the containers stay guaranteed.

plugin_log_filter='in-place resize|while we were not running'
balloon="balloon.balloons.resource-policy.nri.io"
cfg="$TEST_DIR/balloons-in-place-resize.cfg"

resize-state() {
    # Usage: resize-state POD CONTAINER
    #
    # Print the CPU limit which the kubelet reports for CONTAINER of POD,
    # followed by the in-place resize conditions of POD with their reasons,
    # like "4 PodResizeInProgress:Error".
    local pod=$1 ctr=$2
    vm-command-q "kubectl get pod $pod -o jsonpath='{.status.containerStatuses[?(@.name==\"$ctr\")].resources.limits.cpu}{range .status.conditions[?(@.type==\"PodResizePending\")]} {.type}:{.reason}{end}{range .status.conditions[?(@.type==\"PodResizeInProgress\")]} {.type}:{.reason}{end}'"
}

resize-message() {
    # Usage: resize-message POD
    #
    # Print the message of the PodResizeInProgress condition of POD.
    vm-command-q "kubectl get pod $1 -o jsonpath='{.status.conditions[?(@.type==\"PodResizeInProgress\")].message}'"
}

wait-resize-state() {
    # Usage: wait-resize-state POD CONTAINER STATE [MESSAGE]
    #
    # Wait until resize-state POD CONTAINER prints STATE, 60 seconds at
    # most. Fail the test with MESSAGE if it does not.
    local pod=$1 ctr=$2 state=$3 msg=$4
    retry-until --timeout 60 --message "$ctr of $pod in resize state \"$state\"" \
        '[ "$(resize-state "$pod" "$ctr")" == "$state" ]' ||
        error "${msg:-$ctr of $pod is in resize state \"$(resize-state "$pod" "$ctr")\", expected \"$state\"}"
}

verify-cpu-max() {
    # Usage: verify-cpu-max POD CONTAINER CPUS
    #
    # Fail the test unless the CFS quota of CONTAINER of POD, as the
    # container reads it from its cgroup, is CPUS whole CPUs.
    local pod=$1 ctr=$2 cpus=$3 max
    max=$(vm-command-q "kubectl exec $pod -c $ctr -- cat /sys/fs/cgroup/cpu.max")
    [ "$max" == "$(( cpus * 100000 )) 100000" ] ||
        error "$ctr of $pod has cpu.max \"$max\", expected a quota of $cpus CPUs"
}

verify-cpus-unchanged() {
    # Usage: verify-cpus-unchanged POD CONTAINER CPUSET
    #
    # Fail the test unless CONTAINER of POD runs on CPUSET, which
    # container-cpus printed earlier.
    local pod=$1 ctr=$2 cpus=$3 now
    now=$(container-cpus "$pod" "$ctr")
    [ "$now" == "$cpus" ] ||
        error "$ctr of $pod runs on CPUs $now instead of $cpus"
}

cleanup-test --cache
relaunch-policy balloons "$cfg"

# Fit: two 1-CPU containers are in a balloon of 4 CPUs, and one of them
# grows to 2 CPUs. Both stay where they are.
CPU=1 MEM=100M ANN0="$balloon: fixed4" create guaranteed
CPU=1 MEM=100M ANN0="$balloon: fixed4" create guaranteed
report allowed
verify 'len(cpus["pod0c0"]) == 4' \
       'cpus["pod0c0"] == cpus["pod1c0"]'
fixed4_cpus=$(container-cpus pod0 pod0c0)

resize-cpu pod0 pod0c0 2
wait-resize-state pod0 pod0c0 2
wait-assert-log-contains 'resize of container default/pod0/pod0c0 from 1000 to 2000 mCPU: fits in balloon fixed4\[0\]' \
    "the policy did not fit the grown pod0c0 in its balloon"
verify-cpu-max pod0 pod0c0 2
verify-cpus-unchanged pod0 pod0c0 "$fixed4_cpus"
verify-cpus-unchanged pod1 pod1c0 "$fixed4_cpus"
report allowed
verify 'len(cpus["pod0c0"]) == 4' \
       'cpus["pod0c0"] == cpus["pod1c0"]'

# Move: pod0c0 grows to 4 CPUs, which do not fit in the balloon next to
# pod1c0. pod0c0 moves to a new balloon, pod1c0 keeps its CPUs.
resize-cpu pod0 pod0c0 4
wait-resize-state pod0 pod0c0 4
wait-assert-log-contains 'resize of container default/pod0/pod0c0 from 2000 to 4000 mCPU: moved from balloon fixed4\[0\] to fixed4\[1\]' \
    "the policy did not move the grown pod0c0 to a new balloon"
verify-cpu-max pod0 pod0c0 4
verify-cpus-unchanged pod1 pod1c0 "$fixed4_cpus"
report allowed
verify 'len(cpus["pod0c0"]) == 4' \
       'len(cpus["pod1c0"]) == 4' \
       'disjoint_sets(cpus["pod0c0"], cpus["pod1c0"])'
pod0_cpus=$(container-cpus pod0 pod0c0)

# Refuse: pod0c0 grows to 5 CPUs, which no balloon of its type can have.
# The resize is refused, the pod shows the error of the policy, and the
# container keeps its CPUs and its CFS quota.
resize-cpu pod0 pod0c0 5
wait-resize-state pod0 pod0c0 "4 PodResizeInProgress:Error" \
    "the resize of pod0c0 beyond the size of any fixed4 balloon was not refused"
refusal='cannot resize container default/pod0/pod0c0 from 4000 to 5000 mCPU'
retry-until --timeout 30 --message "the message of the policy in the resize condition of pod0" \
    'resize-message pod0 | grep -q "$refusal"' ||
    error "the resize condition of pod0 has the message \"$(resize-message pod0)\", expected one with \"$refusal\""
verify-cpu-max pod0 pod0c0 4
verify-cpus-unchanged pod0 pod0c0 "$pod0_cpus"
verify-cpus-unchanged pod1 pod1c0 "$fixed4_cpus"
report allowed
verify 'len(cpus["pod0c0"]) == 4' \
       'len(cpus["pod1c0"]) == 4' \
       'disjoint_sets(cpus["pod0c0"], cpus["pod1c0"])'

# Reverting the resize ends it, with no update of the container.
resize-cpu pod0 pod0c0 4
wait-resize-state pod0 pod0c0 4 "reverting the refused resize of pod0c0 did not end it"
verify-cpus-unchanged pod0 pod0c0 "$pod0_cpus"

# Resize: a container in a balloon type with no fixed size grows and
# shrinks back. Its balloon follows it, other containers keep their CPUs.
CPU=1 MEM=100M ANN0="$balloon: dynamic" create guaranteed
report allowed
verify 'len(cpus["pod2c0"]) == 1'
pod2_cpus=$(container-cpus pod2 pod2c0)

resize-cpu pod2 pod2c0 3
wait-resize-state pod2 pod2c0 3
wait-assert-log-contains 'resize of container default/pod2/pod2c0 from 1000 to 3000 mCPU: inflated balloon dynamic\[0\]' \
    "the policy did not inflate the balloon of pod2c0"
verify-cpus-unchanged pod0 pod0c0 "$pod0_cpus"
verify-cpus-unchanged pod1 pod1c0 "$fixed4_cpus"
report allowed
verify 'len(cpus["pod2c0"]) == 3' \
       'disjoint_sets(cpus["pod0c0"], cpus["pod1c0"], cpus["pod2c0"])'

resize-cpu pod2 pod2c0 1
wait-resize-state pod2 pod2c0 1
wait-assert-log-contains 'resize of container default/pod2/pod2c0 from 3000 to 1000 mCPU: shrinks in balloon dynamic\[0\]' \
    "the policy did not deflate the balloon of pod2c0"
verify-cpus-unchanged pod0 pod0c0 "$pod0_cpus"
verify-cpus-unchanged pod1 pod1c0 "$fixed4_cpus"
report allowed
verify 'len(cpus["pod2c0"]) == 1'

# Retry: two containers fill the only balloon of a type with a size
# limit, and one of them grows beyond it. The resize is refused until the
# other pod is deleted, when the kubelet's retry of the resize succeeds.
CPU=1 MEM=100M ANN0="$balloon: single" create guaranteed
CPU=2 MEM=100M ANN0="$balloon: single" create guaranteed
report allowed
verify 'len(cpus["pod3c0"]) == 3' \
       'cpus["pod3c0"] == cpus["pod4c0"]'

resize-cpu pod3 pod3c0 2
wait-resize-state pod3 pod3c0 "1 PodResizeInProgress:Error" \
    "the resize of pod3c0 beyond the size of the single balloon was not refused"
report allowed
verify 'len(cpus["pod3c0"]) == 3' \
       'cpus["pod3c0"] == cpus["pod4c0"]'

delete-pods pod4
wait-resize-state pod3 pod3c0 2 \
    "the kubelet's retry of the resize of pod3c0 did not succeed after pod4 was deleted"
report allowed
verify 'len(cpus["pod3c0"]) == 2'

# Restart: the policy allocates the containers again when it starts, with
# the sizes they have now.
relaunch-policy balloons "$cfg"
report allowed
verify 'len(cpus["pod0c0"]) == 4' \
       'len(cpus["pod1c0"]) == 4' \
       'disjoint_sets(cpus["pod0c0"], cpus["pod1c0"])' \
       'len(cpus["pod2c0"]) == 1' \
       'len(cpus["pod3c0"]) == 2'

# Away: the runtime applies a resize without the policy while the plugin
# is not running. The policy notices it when it starts.
helm-terminate
pod2_cpus=$(container-cpus pod2 pod2c0)
resize-cpu pod2 pod2c0 3
wait-resize-state pod2 pod2c0 3
verify-cpus-unchanged pod2 pod2c0 "$pod2_cpus"
helm_config="$cfg" helm-launch balloons
wait-assert-log-contains 'default/pod2/pod2c0: resources changed while we were not running' \
    "the policy did not notice the resize of pod2c0 while it was not running"
report allowed
verify 'len(cpus["pod2c0"]) == 3' \
       'disjoint_sets(cpus["pod0c0"], cpus["pod1c0"], cpus["pod2c0"], cpus["pod3c0"])'

cleanup-test --helm
