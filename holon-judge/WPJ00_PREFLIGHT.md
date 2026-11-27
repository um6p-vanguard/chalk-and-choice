# WP-J00 preflight

The workspace HEAD is `1c0225f1eb5232d7e325cbdf610bfc0d8b17a6e2`. The Computorium tree, WP reports, architecture report and policy are untracked. The owner source inventory contains 204 files and has SHA-256 `32e4e68a517a45a27c19283c6d67e2ebc46da87741a2080e84d690e2434d4c23`. There were no repository-local AGENTS instructions for this workspace. The Judge contribution lives in `holon-judge/`, a standalone platform source directory within the writable checkout.

The inspected Holon source lives at `/home/jalal/Documents/SASE_INTRA/SASE_INTRA`, Git HEAD `f84d2d5eb2f17d6dc415684301fb4507d3128dd6` at its parent repository. Auth, back, front, ticketing and support submodule pointers had pre-existing changes, and LST was untracked. The mounted shared registry and Django adapter are `holon-tasks 1.0.0`. Computorium's reviewed WP08 and WP09 registry additions remain unapplied in that checkout. The Judge needs neither patch. Future owner integration may use them as its separate transport prerequisite.

Reviewed Holon Integration Policy v2.0, the actual Worker README, registry, owner execution and outbox adapter and supervisor, WP00's Judge, domain, risks, plan and AM01 decisions, the WP07–WP09 contracts/reports and the current storage and restricted OpenShift configuration. The platform requires owner-side business logic, separate stores and fixed machine routes. The Judge has its own PostgreSQL schema, workload authentication and private storage. Its dedicated execution controller needs a recorded infrastructure review under the separate sandbox boundary. It adds no Celery pool or Beat process.

## Isolation gate

| Candidate | Local evidence | Decision |
| --- | --- | --- |
| Default Docker OCI runtime | Only runc, containerd runc and NVIDIA are registered. | Useful for a disposable database or control plane. No student workload. |
| gVisor or Kata | Neither runtime is installed. gVisor's built-in rootless mode ignores cgroup errors. | Consider a reviewed cluster RuntimeClass separately. |
| Firecracker/KVM | Linux 6.8.0-149, x86-64, KVM API 12 and a successful KVM_CREATE_VM call. A non-root Bubblewrap process opened an isolated KVM device. Firecracker v1.18.0 booted the trusted PID 1 probe using a read-only guest block disk. | Candidate for an actual local microVM, subject to the full resource and negative tests. |

The host uses systemd 249 and user-delegated cgroup v2 memory and process controllers. A synthetic transient scope set exact memory and task limits. The CPU controller is absent from this user delegation. The candidate design uses one guest vCPU, a hard guest CPU-time resource limit with process creation denied for the student identity, a whole-VM wall watchdog and a scope TTL for launcher loss. Whether those bounds work must be verified inside real jobs. The host package or Docker runtime configuration will not change. The guest root starts from the inspected Python 3.12 image pinned to OCI digest `sha256:abc799c7ee22b0d66f46c367643088a35e048bbabd81212d73c2323aed38c64f`. Firecracker's official release archive hash and the CI guest kernel source are recorded in the runtime build instructions and validation report.

References: [Holon policy](../HOLON_SERVICE_INTEGRATION_POLICY.md), [WP00 Judge design](../docs/computational-course-service/wp00/ASSESSMENT_AND_JUDGE.md), [gVisor rootless documentation](https://gvisor.dev/docs/user_guide/rootless/), [Firecracker host security](https://github.com/firecracker-microvm/firecracker/blob/main/docs/prod-host-setup.md).
